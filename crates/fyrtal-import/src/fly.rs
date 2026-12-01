//! Fly.io: one image, run as one or more process groups described in `fly.toml`.

use toml::{Table, Value};

use crate::draft::{Draft, Health, Unit};
use crate::util::{has_substitution, is_env_name, looks_secret, parse_duration_secs, parse_memory_mb, sentence_list, shell, split_words, url_has_password};
use crate::Input;

/// Top-level keys that make a TOML file a fly.toml. Also what this import reads.
pub(crate) const KNOWN_KEYS: [&str; 14] = [
    "app", "primary_region", "build", "env", "http_service", "services", "processes", "deploy", "vm", "mounts", "statics", "metrics",
    "checks", "experimental",
];
/// Keys whose loss changes nothing.
const HARMLESS: [&str; 5] = ["kill_signal", "kill_timeout", "console_command", "swap_size_mb", "restart"];

/// The process group Fly assumes when `[processes]` is absent.
const DEFAULT_PROCESS: &str = "app";

/// What a Fly machine has when `fly.toml` does not size it: shared-cpu-1x with 256 MB.
const DEFAULT_MACHINE: (f64, f64, u64) = (0.25, 1.0, 256);

/// What a service reserves of a shared vCPU. Fly's shared CPUs may burst to a
/// full core but are entitled to a fraction; the rest becomes `cpuLimit`.
const SHARED_CPU: f64 = 0.25;

pub(crate) fn import(input: &Input, d: &mut Draft) -> Result<(), String> {
    let root: Table = input.main.parse().map_err(|e| format!("fly.toml is not valid TOML: {e}"))?;
    if !KNOWN_KEYS.iter().any(|key| root.contains_key(*key)) {
        return Err("this does not look like a fly.toml: none of its usual sections are there".to_string());
    }
    let app = root.get("app").and_then(Value::as_str).unwrap_or("");
    d.header.push(match app {
        "" => "Imported from a fly.toml. Read the comments and the notes that came with this spec.".to_string(),
        app => format!("Imported from the fly.toml of {app:?}. Read the comments and the notes that came with this spec."),
    });

    let image = match (root.get("build").and_then(|b| b.get("image")).and_then(Value::as_str), input.image) {
        (Some(image), _) => image.to_string(),
        (None, Some(image)) => image.to_string(),
        (None, None) => {
            d.warn(
                None,
                "fly.toml names no image: Fly builds one on every deploy, Fyrtal only pulls images. Build it in CI, push it to a registry and replace the placeholder image in every service and job.",
            );
            d.placeholder_image("app")
        }
    };
    let placeholder = image == d.placeholder_image("app");

    // Process groups, in the order of the file. Without any, Fly runs one called `app`.
    let mut groups: Vec<(String, String)> = Vec::new();
    match root.get("processes").and_then(Value::as_table) {
        Some(processes) if !processes.is_empty() => {
            for (group, line) in processes {
                groups.push((group.clone(), line.as_str().unwrap_or("").to_string()));
            }
        }
        _ => groups.push((DEFAULT_PROCESS.to_string(), String::new())),
    }
    let mut names: Vec<(String, String)> = Vec::new();
    for (group, line) in &groups {
        let name = d.names.claim(group, "process");
        if name != *group {
            d.info(Some(&name), format!("Process group {group:?} is called `{name}` here: names may only have a-z, 0-9 and '-'."));
        }
        let mut unit = Unit::new(&name, &image);
        unit.comments.push(format!("From process group {group:?}."));
        if placeholder {
            unit.comments.push("FIX: the image is a placeholder. Fyrtal pulls images, it does not build them.".to_string());
        }
        unit.command = words(line);
        let program = unit.command.first().map(|word| word.rsplit('/').next().unwrap_or(word));
        if group == "cron" || matches!(program, Some("supercronic" | "crond" | "cron")) {
            d.info(
                Some(&name),
                "This process looks like a cron daemon. It stays a service here; consider replacing it with jobs that have `run: schedule` and a `schedule` of five cron fields in UTC.",
            );
        }
        d.services.push(unit);
        names.push((group.clone(), name));
    }
    if let Some(line) = root.get("deploy").and_then(|deploy| deploy.get("release_command")).and_then(Value::as_str) {
        let name = d.names.claim("release", "job");
        let mut job = Unit::new(&name, &image);
        job.comments.push("From `release_command`: runs to the end before every deploy.".to_string());
        job.command = words(line);
        job.before_deploy = true;
        d.jobs.push(job);
    }

    variables(d, root.get("env"));
    machines(d, root.get("vm"), &names);
    if let Some(service) = root.get("http_service").and_then(Value::as_table) {
        http_service(d, service, &names);
    }
    services(d, root.get("services"), &names);
    top_level_checks(d, root.get("checks"));

    let mounts: Vec<String> = tables(root.get("mounts"))
        .iter()
        .filter_map(|mount| mount.get("destination").and_then(Value::as_str))
        .map(str::to_string)
        .collect();
    if root.contains_key("mounts") {
        let at = if mounts.is_empty() { String::new() } else { format!(" at {}", sentence_list(&mounts)) };
        for unit in &mut d.services {
            unit.comments.push("FIX: fly.toml mounted a volume. Nothing written to disk survives a restart here.".to_string());
        }
        d.warn(
            None,
            format!("The volume mounted{at} was dropped. Only databases have volumes on Fyrtal: whatever a service writes to disk is lost on restart. Keep such data in a database or in object storage elsewhere."),
        );
    }
    if let Some(region) = root.get("primary_region").and_then(Value::as_str) {
        d.info(None, format!("The primary region {region:?} was not carried over. The application runs in the zone chosen for the import."));
    }
    if root.contains_key("statics") {
        d.info(None, "`[[statics]]` was dropped: Fyrtal serves no files itself. The application has to serve them, as it does when run anywhere else.");
    }
    if root.contains_key("metrics") {
        d.info(None, "`[metrics]` was dropped: set `metrics:` on the service to expose Prometheus metrics on Fyrtal.");
    }
    if root.contains_key("experimental") {
        d.info(None, "`[experimental]` was dropped. If it replaced the image's command or entrypoint, set `command` on the service.");
    }
    let unknown: Vec<String> = root.keys().filter(|k| !KNOWN_KEYS.contains(&k.as_str()) && !HARMLESS.contains(&k.as_str())).cloned().collect();
    if !unknown.is_empty() {
        d.info(None, format!("These sections have no counterpart and were not carried over: {}.", sentence_list(&unknown)));
    }
    d.info(
        None,
        "fly.toml lists neither the secrets set with `fly secrets` nor an attached Postgres or Upstash Redis. Add each secret's name to `secrets`, and if the app uses Fly Postgres or Redis, add a database with `engine: postgres` or `engine: redis` and list it under `uses`.",
    );
    Ok(())
}

/// A process command. Fly splits it into words and hands them to the image's
/// entrypoint, which is what `command` means here too.
fn words(line: &str) -> Vec<String> {
    match split_words(line) {
        Some(words) => words,
        // An open quote: let a shell complain about it rather than guess.
        None => shell(line),
    }
}

/// `[env]` goes to every process: plain where harmless, as a secret where the name or value says so.
fn variables(d: &mut Draft, value: Option<&Value>) {
    let Some(env) = value.and_then(Value::as_table) else { return };
    for (name, value) in env {
        if !is_env_name(name) {
            d.warn(None, format!("The variable {name:?} of `[env]` was dropped: its name is not a valid variable name."));
            continue;
        }
        let value = match value {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        if looks_secret(name) || url_has_password(&value) {
            d.secret(name, (!has_substitution(&value)).then_some(value), "fly.toml [env]", None);
            d.info(None, format!("`{name}` from `[env]` looks like a secret, so it is listed under `secrets` and not written into the spec."));
        } else {
            for unit in d.services.iter_mut().chain(d.jobs.iter_mut()) {
                unit.set_env(name, &value);
            }
        }
    }
}

/// `[[vm]]` sizes the machines of the groups it lists, or of all.
fn machines(d: &mut Draft, value: Option<&Value>, names: &[(String, String)]) {
    for unit in d.services.iter_mut().chain(d.jobs.iter_mut()) {
        (unit.cpu, unit.cpu_limit, unit.memory_mb) = (Some(DEFAULT_MACHINE.0), Some(DEFAULT_MACHINE.1), Some(DEFAULT_MACHINE.2));
    }
    let mut odd = false;
    for vm in tables(value) {
        let preset = vm.get("size").and_then(Value::as_str).and_then(machine_size);
        odd |= vm.contains_key("size") && preset.is_none();
        let cpus = vm.get("cpus").and_then(number).or(preset.map(|(_, cpus, _)| cpus));
        let shared = match vm.get("cpu_kind").and_then(Value::as_str) {
            Some(kind) => kind != "performance",
            None => preset.is_none_or(|(shared, _, _)| shared),
        };
        let memory = vm
            .get("memory")
            .or_else(|| vm.get("memory_mb"))
            .and_then(|m| match m {
                Value::String(text) => parse_memory_mb(text, 1024 * 1024),
                other => number(other).filter(|mb| mb.is_finite() && (1.0..=1e9).contains(mb)).map(|mb| mb.round() as u64),
            })
            .or(preset.map(|(_, _, memory)| memory));
        let only: Option<Vec<&str>> = vm.get("processes").and_then(Value::as_array).map(|list| list.iter().filter_map(Value::as_str).collect());
        for unit in d.services.iter_mut().chain(d.jobs.iter_mut()) {
            let group = names.iter().find(|(_, name)| *name == unit.name).map(|(group, _)| group.as_str());
            // A job runs on a machine like the rest unless the section is for certain groups.
            if only.as_ref().is_some_and(|only| !group.is_some_and(|g| only.contains(&g))) {
                continue;
            }
            if let Some(cpus) = cpus {
                (unit.cpu, unit.cpu_limit) = if shared { (Some(cpus * SHARED_CPU), Some(cpus)) } else { (Some(cpus), None) };
            }
            if memory.is_some() {
                unit.memory_mb = memory;
            }
        }
    }
    if odd {
        d.info(None, "A machine size in `[[vm]]` is not one this import knows. Set `resources` yourself.");
    }
    d.info(
        None,
        format!("Machines became reservations: a shared vCPU reserves {SHARED_CPU} CPU and may burst to a full one (`cpuLimit`), a performance vCPU reserves a full one. Without `[[vm]]` a process gets what Fly's smallest machine has, 256Mi. Fyrtal bills what is reserved: adjust `resources` to what each process needs."),
    );
}

/// `shared-cpu-2x` and its like: whether the CPU is shared, how many, and memory in MiB.
fn machine_size(size: &str) -> Option<(bool, f64, u64)> {
    let (kind, count) = size.rsplit_once('-')?;
    let cpus: u32 = count.strip_suffix('x')?.parse().ok()?;
    match kind {
        "shared-cpu" if cpus <= 16 => Some((true, f64::from(cpus), 256 * u64::from(cpus))),
        "performance" | "dedicated-cpu" if cpus <= 64 => Some((false, f64::from(cpus), 2048 * u64::from(cpus))),
        _ => None,
    }
}

/// The units a section applies to: those it lists under `processes`, otherwise
/// the default group, otherwise the first, as Fly does.
fn selected(section: &Table, names: &[(String, String)]) -> Vec<String> {
    match section.get("processes").and_then(Value::as_array) {
        Some(list) => {
            let listed: Vec<&str> = list.iter().filter_map(Value::as_str).collect();
            names.iter().filter(|(group, _)| listed.contains(&group.as_str())).map(|(_, name)| name.clone()).collect()
        }
        None => names
            .iter()
            .find(|(group, _)| group == DEFAULT_PROCESS)
            .or(names.first())
            .map(|(_, name)| vec![name.clone()])
            .unwrap_or_default(),
    }
}

fn http_service(d: &mut Draft, service: &Table, names: &[(String, String)]) {
    let port = service.get("internal_port").and_then(Value::as_integer).and_then(|p| u16::try_from(p).ok()).filter(|p| *p != 0);
    let health = tables(service.get("checks")).iter().find_map(|check| http_check(check));
    let replicas = service.get("min_machines_running").and_then(Value::as_integer);
    let stops = match service.get("auto_stop_machines") {
        Some(Value::Boolean(on)) => *on,
        Some(Value::String(mode)) => mode != "off",
        _ => false,
    };
    for name in selected(service, names) {
        if let Some(unit) = d.services.iter_mut().find(|u| u.name == name) {
            if let Some(port) = port {
                unit.port = Some(port);
                unit.public = true;
                unit.comments.push("From `[http_service]`: reachable from the internet under a hostname of the platform.".to_string());
            }
            if unit.health.is_none() {
                unit.health = health.clone();
            }
            if let Some(count) = replicas {
                unit.replicas = count.clamp(1, 1000) as u32;
            }
        }
        if port.is_none() {
            d.warn(Some(&name), "`[http_service]` has no `internal_port`, so the service has no port and is not public. Add `port` and `public: true`.");
        }
        if stops || replicas == Some(0) {
            d.info(
                Some(&name),
                "Fly stopped its machines when no requests came in. Fyrtal does not scale to zero: at least one copy always runs and is billed.",
            );
        }
    }
}

/// `[[services]]`: the older, more general way to describe ports.
fn services(d: &mut Draft, value: Option<&Value>, names: &[(String, String)]) {
    for service in tables(value) {
        let port = service.get("internal_port").and_then(Value::as_integer).and_then(|p| u16::try_from(p).ok()).filter(|p| *p != 0);
        let udp = service.get("protocol").and_then(Value::as_str) == Some("udp");
        // Public means HTTP under a hostname: a port with an http or tls handler, or 80 and 443.
        let web = !udp
            && tables(service.get("ports")).iter().any(|p| {
                let handlers: Vec<&str> = p.get("handlers").and_then(Value::as_array).map(|h| h.iter().filter_map(Value::as_str).collect()).unwrap_or_default();
                handlers.contains(&"http") || handlers.contains(&"tls") || matches!(p.get("port").and_then(Value::as_integer), Some(80 | 443))
            });
        let published = service.contains_key("ports");
        let health = tables(service.get("http_checks")).iter().find_map(|check| http_check(check));
        let replicas = service.get("min_machines_running").and_then(Value::as_integer);
        for name in selected(service, names) {
            let Some(unit) = d.services.iter_mut().find(|u| u.name == name) else { continue };
            let Some(port) = port.filter(|_| !udp) else {
                d.warn(Some(&name), "A `[[services]]` section without a TCP `internal_port` was dropped. Fyrtal services listen on one TCP port.");
                continue;
            };
            if unit.port.is_some_and(|known| known != port) {
                let kept = unit.port.unwrap_or(0);
                d.warn(Some(&name), format!("A Fyrtal service has one port. {kept} is kept; {port} is not reachable."));
                continue;
            }
            unit.port = Some(port);
            if unit.health.is_none() {
                unit.health = health.clone();
            }
            if let Some(count) = replicas {
                unit.replicas = count.clamp(1, 1000) as u32;
            }
            if web {
                unit.public = true;
            } else if published {
                d.warn(
                    Some(&name),
                    format!("Port {port} was published on Fly as plain TCP. Fyrtal makes services public over HTTPS under a hostname only, so it is reachable from other services but not from the internet."),
                );
            }
        }
    }
}

/// `[checks]` at the top level: named checks for the default process.
fn top_level_checks(d: &mut Draft, value: Option<&Value>) {
    let Some(checks) = value.and_then(Value::as_table) else { return };
    let health = checks.values().filter_map(Value::as_table).filter(|c| c.get("type").and_then(Value::as_str) == Some("http")).find_map(http_check);
    let mut dropped = health.is_none();
    if let Some(health) = health {
        match d.services.iter_mut().find(|u| u.port.is_some() && u.health.is_none()) {
            Some(unit) => unit.health = Some(health),
            None => dropped = true,
        }
    }
    if dropped {
        d.info(None, "`[checks]` was not carried over: only an HTTP check on a service's own port has a counterpart. Add `health` to the service by hand.");
    }
}

/// An HTTP check with a path. Fly's intervals may be `10s` or milliseconds as a number.
fn http_check(check: &Table) -> Option<Health> {
    let path = check.get("path").and_then(Value::as_str).filter(|p| p.starts_with('/'))?;
    let seconds = |key: &str| match check.get(key)? {
        Value::String(text) => parse_duration_secs(text),
        Value::Integer(ms) if *ms > 0 => Some((*ms as u64).div_ceil(1000)),
        _ => None,
    };
    Some(Health {
        command: None,
        path: Some(path.to_string()),
        interval: seconds("interval"),
        timeout: seconds("timeout"),
        retries: None,
        start_period: seconds("grace_period"),
    })
}

/// A section that may be written once (`[vm]`) or several times (`[[vm]]`).
fn tables(value: Option<&Value>) -> Vec<&Table> {
    match value {
        Some(Value::Table(table)) => vec![table],
        Some(Value::Array(list)) => list.iter().filter_map(Value::as_table).collect(),
        _ => Vec::new(),
    }
}

fn number(value: &Value) -> Option<f64> {
    match value {
        Value::Integer(n) if *n > 0 => Some(*n as f64),
        Value::Float(f) if *f > 0.0 && f.is_finite() => Some(*f),
        _ => None,
    }
}
