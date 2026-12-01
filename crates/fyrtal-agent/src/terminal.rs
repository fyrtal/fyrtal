//! A shell in a pod's container, on a terminal of its own.
//!
//! The control plane asks for one on behalf of a person at the console. The
//! agent connects back to it, creates a pseudo-terminal, starts a shell in the
//! container attached to it, and copies bytes both ways until the shell ends
//! or the person leaves. Programs that draw on the screen work, because to
//! them this is a real terminal with a size that follows the person's window.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::process::Stdio;
use std::time::Duration;

use fyrtal_spec::terminal as wire;
use serde_json::{json, Value};
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

/// Bash where the image has it, the plain shell otherwise.
const SHELL: &str = "command -v bash >/dev/null 2>&1 && exec bash; exec sh";
/// Every process of a terminal carries this variable, so what is left of one can be found.
const MARK: &str = "FYRTAL_TERMINAL";
const CONNECT_PATIENCE: Duration = Duration::from_secs(10);
/// Typed input that the shell does not take for this long ends the terminal.
const WRITE_PATIENCE: Duration = Duration::from_secs(10);

fn last_error<T>() -> io::Result<T> {
    Err(io::Error::last_os_error())
}

/// A new pseudo-terminal of the given size: the side kept here, and the side the shell gets.
fn open_pty(cols: u16, rows: u16) -> io::Result<(OwnedFd, OwnedFd)> {
    let (mut ours, mut theirs) = (-1, -1);
    let mut size = libc::winsize { ws_row: rows, ws_col: cols, ws_xpixel: 0, ws_ypixel: 0 };
    // SAFETY: the pointers are to live locals; the two that may be null are null.
    if unsafe { libc::openpty(&mut ours, &mut theirs, std::ptr::null_mut(), std::ptr::null_mut(), &mut size) } != 0 {
        return last_error();
    }
    // SAFETY: openpty succeeded, so both are open descriptors nobody else owns.
    let (ours, theirs) = unsafe { (OwnedFd::from_raw_fd(ours), OwnedFd::from_raw_fd(theirs)) };
    // Our side must not leak into the shell, and is read without blocking.
    // SAFETY: plain flag changes on a descriptor we own.
    unsafe {
        let fd = ours.as_raw_fd();
        if libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) < 0 {
            return last_error();
        }
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return last_error();
        }
    }
    Ok((ours, theirs))
}

fn set_size(pty: &OwnedFd, cols: u16, rows: u16) {
    let size = libc::winsize { ws_row: rows, ws_col: cols, ws_xpixel: 0, ws_ypixel: 0 };
    // SAFETY: the descriptor is open and the pointer is to a live local.
    unsafe { libc::ioctl(pty.as_raw_fd(), libc::TIOCSWINSZ as _, &size) };
}

/// Starts `program` with the terminal as its input, output and controlling terminal.
fn spawn_on(theirs: OwnedFd, program: &str, args: &[String]) -> io::Result<tokio::process::Child> {
    let mut command = tokio::process::Command::new(program);
    command
        .args(args)
        .stdin(Stdio::from(theirs.try_clone()?))
        .stdout(Stdio::from(theirs.try_clone()?))
        .stderr(Stdio::from(theirs))
        .kill_on_drop(true);
    // SAFETY: only async-signal-safe calls between fork and exec.
    unsafe {
        command.pre_exec(|| {
            // A session of its own, led by this process, with the terminal as its
            // controlling terminal: that is what makes Ctrl-C and window changes work.
            if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                return last_error();
            }
            Ok(())
        });
    }
    // The command holds copies of the shell's side until it is dropped; while any
    // copy is open here, the end of the shell would not be seen.
    command.spawn()
}

async fn write_frame<W: AsyncWrite + Unpin>(to: &mut W, kind: u8, payload: &[u8]) -> io::Result<()> {
    to.write_all(&wire::header(kind, payload.len())).await?;
    to.write_all(payload).await?;
    to.flush().await
}

async fn read_frame<R: AsyncRead + Unpin>(from: &mut R) -> io::Result<(u8, Vec<u8>)> {
    let mut header = [0u8; wire::HEADER];
    from.read_exact(&mut header).await?;
    let (kind, len) = wire::parse_header(header).ok_or_else(|| io::Error::other("a frame is too long"))?;
    let mut payload = vec![0u8; len];
    from.read_exact(&mut payload).await?;
    Ok((kind, payload))
}

async fn write_all(pty: &AsyncFd<OwnedFd>, mut bytes: &[u8]) -> io::Result<()> {
    while !bytes.is_empty() {
        let mut ready = pty.writable().await?;
        // SAFETY: the buffer is valid for its length.
        let wrote = ready.try_io(|fd| match unsafe { libc::write(fd.as_raw_fd(), bytes.as_ptr().cast(), bytes.len()) } {
            n if n < 0 => last_error(),
            n => Ok(n as usize),
        });
        match wrote {
            Ok(Ok(n)) => bytes = &bytes[n..],
            Ok(Err(e)) => return Err(e),
            Err(_not_ready) => {}
        }
    }
    Ok(())
}

enum End {
    /// The program ended or closed the terminal.
    Program,
    /// The person left, or the control plane did.
    Person,
}

/// Copies between a connection and a program on a new terminal, until the
/// program ends or the connection does.
async fn serve<S>(stream: S, program: &str, args: &[String], size: (u16, u16)) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let (mut from_person, mut to_person) = tokio::io::split(stream);
    let started = open_pty(size.0, size.1).and_then(|(ours, theirs)| {
        // SAFETY: the descriptor is owned by the value handed over and stays open as long as it.
        let ours = unsafe { AsyncFd::register(ours) }.map_err(io::Error::from)?;
        Ok((ours, spawn_on(theirs, program, args)?))
    });
    let (pty, mut child) = match started {
        Ok(started) => started,
        Err(e) => {
            let how = json!({ "code": null, "message": format!("cannot start a shell: {e}") });
            write_frame(&mut to_person, wire::EXIT, how.to_string().as_bytes()).await?;
            return to_person.shutdown().await;
        }
    };

    // Frames are read in a task of their own: reading one cannot be abandoned halfway.
    let (frames_in, mut frames) = mpsc::channel::<(u8, Vec<u8>)>(16);
    let reader = tokio::spawn(async move {
        while let Ok(frame) = read_frame(&mut from_person).await {
            if frames_in.send(frame).await.is_err() {
                break;
            }
        }
    });

    let mut buffer = vec![0u8; 16 * 1024];
    let end = loop {
        tokio::select! {
            ready = pty.readable() => {
                let Ok(mut ready) = ready else { break End::Program };
                // SAFETY: the buffer is valid for its length.
                let read = ready.try_io(|fd| match unsafe { libc::read(fd.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len()) } {
                    n if n < 0 => last_error(),
                    n => Ok(n as usize),
                });
                match read {
                    // Nothing more will come: every copy of the other side is closed.
                    Ok(Ok(0)) | Ok(Err(_)) => break End::Program,
                    Ok(Ok(n)) => {
                        if write_frame(&mut to_person, wire::DATA, &buffer[..n]).await.is_err() {
                            break End::Person;
                        }
                    }
                    Err(_not_ready) => {}
                }
            }
            frame = frames.recv() => match frame {
                None => break End::Person,
                Some((wire::DATA, bytes)) => {
                    match tokio::time::timeout(WRITE_PATIENCE, write_all(&pty, &bytes)).await {
                        Ok(Ok(())) => {}
                        _ => break End::Program,
                    }
                }
                Some((wire::RESIZE, payload)) => {
                    if let Some((cols, rows)) = wire::parse_resize(&payload) {
                        set_size(pty.get_ref(), cols, rows);
                    }
                }
                Some(_) => {}
            },
        }
    };
    reader.abort();

    if let End::Program = end {
        let code = match tokio::time::timeout(Duration::from_secs(5), child.wait()).await {
            Ok(Ok(status)) => status.code(),
            _ => None,
        };
        let _ = write_frame(&mut to_person, wire::EXIT, json!({ "code": code }).to_string().as_bytes()).await;
    }
    let _ = child.start_kill();
    let _ = child.wait().await;
    let _ = to_person.shutdown().await;
    Ok(())
}

/// Ends whatever a terminal left running. Killing the program that attached to
/// the container does not end the shell inside it, so the shell and everything
/// started from it are found by the mark they inherited: asked to end first,
/// then made to.
async fn sweep(id: &str) {
    let needle = format!("{MARK}={id}");
    let marked = move || -> Vec<i32> {
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return Vec::new();
        };
        entries
            .flatten()
            .filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok())
            .filter(|pid| {
                std::fs::read(format!("/proc/{pid}/environ"))
                    .map(|env| env.split(|b| *b == 0).any(|v| v == needle.as_bytes()))
                    .unwrap_or(false)
            })
            .collect()
    };
    for signal in [libc::SIGHUP, libc::SIGKILL] {
        let found = marked();
        if found.is_empty() {
            return;
        }
        for pid in found {
            // SAFETY: sending a signal has no memory effects.
            unsafe { libc::kill(pid, signal) };
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// Serves one terminal from the control plane's request to its end.
pub async fn run(
    client: reqwest::Client,
    control_url: String,
    runtime: String,
    podman: String,
    runtime_dir: std::path::PathBuf,
    request: Value,
) {
    let id = request["terminal"].as_str().unwrap_or_default().to_string();
    let pod = request["pod"].as_str().unwrap_or_default().to_string();
    // Both come from the control plane; they still must not be able to mean anything else on a command line.
    let plain = |s: &str| !s.is_empty() && s.len() <= 80 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !plain(&id) || !plain(&pod) {
        return;
    }
    let side = |key: &str, default: u16| request[key].as_u64().map(|n| n.min(u16::MAX as u64) as u16).unwrap_or(default);
    let size = wire::clamp_size(side("cols", wire::DEFAULT_SIZE.0), side("rows", wire::DEFAULT_SIZE.1));

    let asked = client
        .get(format!("{}/v1/agent/terminals/{id}", control_url.trim_end_matches('/')))
        .header(reqwest::header::CONNECTION, "upgrade")
        .header(reqwest::header::UPGRADE, wire::PROTOCOL)
        .send();
    let response = match tokio::time::timeout(CONNECT_PATIENCE, asked).await {
        Ok(Ok(r)) if r.status() == reqwest::StatusCode::SWITCHING_PROTOCOLS => r,
        _ => return, // the person gave up, or the control plane is away
    };
    let Ok(stream) = response.upgrade().await else {
        return;
    };
    let (program, args): (String, Vec<String>) = if runtime == "podman" {
        (
            podman,
            ["exec", "-it", "--env", "TERM=xterm-256color", "--env", &format!("{MARK}={id}"), &format!("fy-{pod}"), "sh", "-c", SHELL]
                .iter()
                .map(|s| s.to_string())
                .collect(),
        )
    } else {
        let oci_state = runtime_dir
            .parent()
            .unwrap_or(&runtime_dir)
            .join("oci")
            .join("state")
            .to_string_lossy()
            .into_owned();
        (
            runtime,
            [
                "--root",
                &oci_state,
                "exec",
                "-t",
                "--env",
                "TERM=xterm-256color",
                "--env",
                &format!("{MARK}={id}"),
                &format!("fy-{pod}"),
                "sh",
                "-c",
                SHELL,
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
        )
    };
    let _ = serve(stream, &program, &args, size).await;
    sweep(&id).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs a program on a terminal with scripted input; returns what it printed and how it ended.
    async fn session(script: &str, input: Vec<(u8, Vec<u8>)>) -> (String, Value) {
        let (ours, theirs) = tokio::io::duplex(4096);
        let args = vec!["-c".to_string(), script.to_string()];
        let serving = tokio::spawn(async move { serve(theirs, "sh", &args, (80, 24)).await });
        let (mut from, mut to) = tokio::io::split(ours);
        for (kind, payload) in input {
            write_frame(&mut to, kind, &payload).await.unwrap();
        }
        let mut printed = Vec::new();
        let how = loop {
            match tokio::time::timeout(Duration::from_secs(20), read_frame(&mut from)).await.expect("the terminal went quiet").unwrap() {
                (wire::DATA, bytes) => printed.extend(bytes),
                (wire::EXIT, bytes) => break serde_json::from_slice(&bytes).unwrap(),
                _ => {}
            }
        };
        serving.await.unwrap().unwrap();
        (String::from_utf8_lossy(&printed).into_owned(), how)
    }

    #[tokio::test]
    async fn a_program_sees_a_real_terminal_of_the_given_size() {
        let (printed, how) = session("test -t 0 && test -t 1 && echo tty-yes; stty size; exit 3", vec![]).await;
        assert!(printed.contains("tty-yes"), "{printed:?}");
        assert!(printed.contains("24 80"), "{printed:?}");
        assert_eq!(how["code"], 3);
    }

    #[tokio::test]
    async fn typing_reaches_the_program_and_the_window_can_change() {
        let input = vec![(wire::RESIZE, wire::resize(132, 43).to_vec()), (wire::DATA, b"hello there\n".to_vec())];
        let (printed, how) = session("read line; echo \"got: $line\"; stty size", input).await;
        assert!(printed.contains("got: hello there"), "{printed:?}");
        assert!(printed.contains("43 132"), "{printed:?}");
        assert_eq!(how["code"], 0);
    }

    #[tokio::test]
    async fn ctrl_c_interrupts_what_runs_in_the_terminal() {
        // 0x03 is what a terminal sends for Ctrl-C; the terminal turns it into a signal.
        let script = "trap 'echo interrupted; exit 7' INT; echo ready; sleep 30 & wait";
        let (ours, theirs) = tokio::io::duplex(4096);
        let args = vec!["-c".to_string(), script.to_string()];
        let serving = tokio::spawn(async move { serve(theirs, "sh", &args, (80, 24)).await });
        let (mut from, mut to) = tokio::io::split(ours);
        let mut printed = String::new();
        let how: Value = loop {
            match tokio::time::timeout(Duration::from_secs(20), read_frame(&mut from)).await.expect("the terminal went quiet").unwrap() {
                (wire::DATA, bytes) => {
                    let first = !printed.contains("ready");
                    printed.push_str(&String::from_utf8_lossy(&bytes));
                    if first && printed.contains("ready") {
                        write_frame(&mut to, wire::DATA, &[3]).await.unwrap();
                    }
                }
                (wire::EXIT, bytes) => break serde_json::from_slice(&bytes).unwrap(),
                _ => {}
            }
        };
        serving.await.unwrap().unwrap();
        assert!(printed.contains("interrupted"), "{printed:?}");
        assert_eq!(how["code"], 7);
    }

    #[tokio::test]
    async fn the_program_ends_when_the_person_leaves() {
        let (ours, theirs) = tokio::io::duplex(4096);
        let args = vec!["-c".to_string(), "echo ready; sleep 600".to_string()];
        let serving = tokio::spawn(async move { serve(theirs, "sh", &args, (80, 24)).await });
        let (mut from, to) = tokio::io::split(ours);
        let (kind, _) = read_frame(&mut from).await.unwrap();
        assert_eq!(kind, wire::DATA);
        drop((from, to));
        tokio::time::timeout(Duration::from_secs(10), serving).await.expect("the terminal outlived the person").unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_program_that_cannot_start_is_reported() {
        let (ours, theirs) = tokio::io::duplex(4096);
        let serving = tokio::spawn(async move { serve(theirs, "/no/such/program", &[], (80, 24)).await });
        let (mut from, _to) = tokio::io::split(ours);
        let (kind, bytes) = read_frame(&mut from).await.unwrap();
        assert_eq!(kind, wire::EXIT);
        let how: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(how["message"].as_str().unwrap().contains("cannot start a shell"));
        serving.await.unwrap().unwrap();
    }
}
