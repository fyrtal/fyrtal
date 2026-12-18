//! The routing table and the file it is loaded from.
//!
//! Another program decides which host names exist and where their pods are.
//! It writes the answer to a JSON file and replaces the file with a rename,
//! so the edge always reads a whole file:
//!
//! ```json
//! { "routes": { "shop.example.com": ["[fd00:f::1234]:8443"] },
//!   "challenges": { "<acme token>": "<key authorization>" } }
//! ```
//!
//! The edge looks at the file once a second and loads it when it has changed.
//! A file that is missing means there is nothing to route. A file that cannot
//! be understood is a mistake by the writer, and the routes that worked a
//! second ago are kept rather than taking every site down.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;
use tokio::io::AsyncReadExt;

use crate::normalise_host;

/// An IPv6 `/64` prefix identifying pods hosted on the same machine as this edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalPrefix(u64);

impl LocalPrefix {
    /// Parses a `/64` IPv6 prefix such as `2001:db8:1:2::/64`.
    pub fn parse(text: &str) -> Result<Self> {
        let (addr, bits) = text
            .trim()
            .split_once('/')
            .ok_or_else(|| anyhow!("local prefix {text:?} must be an IPv6 /64"))?;
        if bits != "64" {
            bail!("local prefix {text:?} must have a /64 mask");
        }
        let ip: Ipv6Addr = addr
            .parse()
            .with_context(|| format!("invalid IPv6 address in {text:?}"))?;
        Ok(Self((u128::from(ip) >> 64) as u64))
    }

    pub fn contains(&self, addr: SocketAddr) -> bool {
        match addr.ip() {
            IpAddr::V6(v6) => ((u128::from(v6) >> 64) as u64) == self.0,
            IpAddr::V4(_) => false,
        }
    }
}

/// How often the routes file is checked for changes.
pub const RELOAD_EVERY: Duration = Duration::from_secs(1);

/// The routes file as written on disk. Both keys may be left out.
#[derive(Deserialize)]
struct RoutesFile {
    #[serde(default)]
    routes: HashMap<String, Vec<String>>,
    #[serde(default)]
    challenges: HashMap<String, String>,
    /// The key the edge signs its headers with, in hexadecimal.
    #[serde(default)]
    key: Option<String>,
    /// Optional previous key kept during dual-key rotation overlap.
    #[serde(default)]
    previous_key: Option<String>,
}

fn from_hex(text: &str) -> Option<Vec<u8>> {
    (text.len().is_multiple_of(2) && !text.is_empty())
        .then(|| (0..text.len()).step_by(2).map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok()).collect())
        .flatten()
}

/// The backends of one host name and whose turn it is.
#[derive(Debug)]
struct Route {
    backends: Vec<SocketAddr>,
    next: AtomicUsize,
}

/// Everything the edge knows about where traffic goes.
#[derive(Debug, Default)]
pub struct Table {
    routes: HashMap<String, Route>,
    /// Index of every active backend IPv6 address → backend SocketAddr, used for
    /// stateless QUIC-LB SCID routing while preventing open UDP reflection.
    backends_by_ip: HashMap<Ipv6Addr, SocketAddr>,
    challenges: HashMap<String, String>,
    key: Option<Vec<u8>>,
    previous_key: Option<Vec<u8>>,
}

fn normalise_route_key(raw: &str) -> Option<String> {
    if let Some(rest) = raw.strip_prefix("*.") {
        let base = normalise_host(rest)?;
        return base.contains('.').then(|| format!("*.{base}"));
    }
    normalise_host(raw)
}

fn wildcard_parent(host: &str) -> Option<String> {
    let (_, parent) = host.split_once('.')?;
    parent.contains('.').then(|| format!("*.{parent}"))
}

impl Table {
    /// How many names the table routes.
    pub fn len(&self) -> usize {
        self.routes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }

    /// Reads a table from the contents of a routes file.
    ///
    /// One bad host name or backend address fails the whole file. The writer
    /// is a program, so a bad entry is a bug in it, and half a table would
    /// hide that.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let file: RoutesFile = serde_json::from_slice(bytes)?;
        let mut routes = HashMap::new();
        let mut backends_by_ip = HashMap::new();
        for (host, addresses) in file.routes {
            let name = normalise_route_key(&host).ok_or_else(|| anyhow!("{host:?} is not a host name"))?;
            let backends = addresses
                .iter()
                .map(|a| a.parse().with_context(|| format!("backend {a:?} of {host} is not an address with a port")))
                .collect::<Result<Vec<SocketAddr>>>()?;
            for &addr in &backends {
                let ip = match addr.ip() {
                    IpAddr::V6(v6) => v6,
                    IpAddr::V4(v4) => v4.to_ipv6_mapped(),
                };
                backends_by_ip.insert(ip, addr);
            }
            routes.insert(name, Route { backends, next: AtomicUsize::new(0) });
        }
        let key = match &file.key {
            Some(text) => Some(from_hex(text).ok_or_else(|| anyhow!("the signing key is not hexadecimal"))?),
            None => None,
        };
        let previous_key = match &file.previous_key {
            Some(text) if !text.is_empty() => Some(
                from_hex(text).ok_or_else(|| anyhow!("the previous signing key is not hexadecimal"))?,
            ),
            _ => None,
        };
        Ok(Self { routes, backends_by_ip, challenges: file.challenges, key, previous_key })
    }

    /// Resolves an active backend SocketAddr by its IPv6 (or IPv4-mapped IPv6) address.
    /// Returns `None` if no active route points at `ip`, preventing UDP reflection.
    pub fn backend_for_ip(&self, ip: Ipv6Addr) -> Option<SocketAddr> {
        self.backends_by_ip.get(&ip).copied()
    }

    /// Whether `host` (already normalised) is served here (exact match or single-label wildcard).
    pub fn has_route(&self, host: &str) -> bool {
        self.routes.contains_key(host)
            || wildcard_parent(host).is_some_and(|w| self.routes.contains_key(&w))
    }

    /// The backends of `host` in the order to try them for one connection, or
    /// `None` when the name is unknown.
    ///
    /// Each call starts one backend further along, which spreads connections
    /// evenly. The rest follow so that a caller that cannot reach the first
    /// can move on, trying each one once.
    pub fn backends(&self, host: &str) -> Option<Vec<SocketAddr>> {
        self.backends_preferring(host, None)
    }

    /// As [`Table::backends`], but when `local` is set, pods hosted on this
    /// machine are tried first (round-robin), with remote pods appended as
    /// automatic failover so local traffic skips a cross-host network hop.
    pub fn backends_preferring(&self, host: &str, local: Option<LocalPrefix>) -> Option<Vec<SocketAddr>> {
        let route = self
            .routes
            .get(host)
            .or_else(|| wildcard_parent(host).and_then(|w| self.routes.get(&w)))?;
        let count = route.backends.len();
        if count == 0 {
            return Some(Vec::new());
        }
        let turn = route.next.fetch_add(1, Ordering::Relaxed);
        let Some(prefix) = local else {
            let first = turn % count;
            return Some((0..count).map(|i| route.backends[(first + i) % count]).collect());
        };
        let (local_b, remote_b): (Vec<SocketAddr>, Vec<SocketAddr>) =
            route.backends.iter().copied().partition(|a| prefix.contains(*a));
        if local_b.is_empty() || remote_b.is_empty() {
            let first = turn % count;
            return Some((0..count).map(|i| route.backends[(first + i) % count]).collect());
        }
        let mut ordered = Vec::with_capacity(count);
        let lfirst = turn % local_b.len();
        for i in 0..local_b.len() {
            ordered.push(local_b[(lfirst + i) % local_b.len()]);
        }
        let rfirst = turn % remote_b.len();
        for i in 0..remote_b.len() {
            ordered.push(remote_b[(rfirst + i) % remote_b.len()]);
        }
        Some(ordered)
    }

    /// The key headers are signed with. Pods of an installation that hands one
    /// out accept no connection without the signature.
    pub fn key(&self) -> Option<&[u8]> {
        self.key.as_deref()
    }

    /// Previous signing key accepted for QUIC SCID / return-envelope verification
    /// during key rotation overlap.
    pub fn previous_key(&self) -> Option<&[u8]> {
        self.previous_key.as_deref()
    }

    /// The key authorization to serve for an ACME HTTP-01 `token`.
    pub fn challenge(&self, token: &str) -> Option<&str> {
        self.challenges.get(token).map(String::as_str)
    }

    fn summary(&self) -> String {
        format!("{} routes, {} challenges", self.routes.len(), self.challenges.len())
    }
}

/// The table in use right now, shared by every connection.
///
/// A connection takes the current table once and works with that copy, so a
/// reload never changes a table under a connection that is using it.
#[derive(Clone, Default)]
pub struct Routes(Arc<RwLock<Arc<Table>>>);

impl Routes {
    pub fn current(&self) -> Arc<Table> {
        // A poisoned lock still holds a whole table: it is only ever replaced in one step.
        self.0.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn replace(&self, table: Table) {
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(table);
    }
}

/// What identifies one version of the routes file. A rename always changes
/// the inode, which catches a replacement of the same size within the
/// resolution of the modification time.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Stamp {
    modified: Option<SystemTime>,
    len: u64,
    inode: u64,
}

impl Stamp {
    fn of(meta: &std::fs::Metadata) -> Self {
        Self { modified: meta.modified().ok(), len: meta.len(), inode: meta.ino() }
    }
}

/// Keeps [`Routes`] in step with the routes file.
pub struct Watcher {
    path: PathBuf,
    routes: Routes,
    /// The version of the file that was read last, whether or not it parsed.
    loaded: Option<Stamp>,
    /// The problem reported last, so that it is said once and not every second.
    problem: Option<String>,
}

impl Watcher {
    pub fn new(path: PathBuf, routes: Routes) -> Self {
        Self { path, routes, loaded: None, problem: None }
    }

    /// Checks the file every `every` and never returns.
    pub async fn run(mut self, every: Duration) {
        loop {
            self.poll().await;
            tokio::time::sleep(every).await;
        }
    }

    /// Looks at the file once and loads it if it has changed.
    pub async fn poll(&mut self) {
        let unchanged = match tokio::fs::metadata(&self.path).await {
            Ok(meta) => self.loaded == Some(Stamp::of(&meta)),
            Err(_) => false,
        };
        if unchanged {
            return;
        }
        let (stamp, bytes) = match self.read().await {
            Ok(read) => read,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Not remembering a stamp means the file is tried again every second.
                self.loaded = None;
                if self.report(format!("cannot read {}: {e}; routing nothing", self.path.display())) {
                    self.routes.replace(Table::default());
                }
                return;
            }
            Err(e) => {
                // Transient I/O errors (e.g. EMFILE/EACCES) keep the last known table rather than taking down all sites.
                self.loaded = None;
                self.report(format!("cannot read {}: {e}; keeping the routes already loaded", self.path.display()));
                return;
            }
        };
        self.loaded = Some(stamp);
        match Table::parse(&bytes) {
            Ok(table) => {
                eprintln!("fyrtal-edge: loaded {}: {}", self.path.display(), table.summary());
                self.problem = None;
                self.routes.replace(table);
            }
            Err(e) => {
                self.report(format!("cannot understand {}: {e:#}; keeping the routes already loaded", self.path.display()));
            }
        }
    }

    /// Reads the file and the stamp of exactly the version that was read, by
    /// asking the open file rather than the path.
    async fn read(&self) -> std::io::Result<(Stamp, Vec<u8>)> {
        let mut file = tokio::fs::File::open(&self.path).await?;
        let stamp = Stamp::of(&file.metadata().await?);
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).await?;
        Ok((stamp, bytes))
    }

    /// Logs `problem` unless it is the one logged last. Returns whether it was new.
    fn report(&mut self, problem: String) -> bool {
        if self.problem.as_deref() == Some(problem.as_str()) {
            return false;
        }
        eprintln!("fyrtal-edge: {problem}");
        self.problem = Some(problem);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn addr(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    #[test]
    fn parses_the_documented_file() {
        let table = Table::parse(
            br#"{ "routes": { "shop.example.com": ["[fd00:f::1234]:8443", "[fd00:f::5678]:8443"] },
                  "challenges": { "tok": "tok.thumb" } }"#,
        )
        .unwrap();
        assert!(table.has_route("shop.example.com"));
        assert!(!table.has_route("other.example.com"));
        assert_eq!(table.challenge("tok"), Some("tok.thumb"));
        assert_eq!(table.challenge("nope"), None);
        assert_eq!(table.backends("other.example.com"), None);
    }

    #[test]
    fn both_keys_are_optional() {
        for text in ["{}", r#"{"routes":{}}"#, r#"{"challenges":{}}"#] {
            let table = Table::parse(text.as_bytes()).unwrap();
            assert_eq!(table.summary(), "0 routes, 0 challenges");
        }
    }

    #[test]
    fn route_names_are_normalised() {
        let table = Table::parse(br#"{"routes":{"Shop.Example.COM.":["127.0.0.1:1"]}}"#).unwrap();
        assert!(table.has_route("shop.example.com"));
    }

    #[test]
    fn bad_files_are_refused() {
        for text in [
            "",
            "not json",
            r#"{"routes":[]}"#,
            r#"{"routes":{"a.example":["no-port"]}}"#,
            r#"{"routes":{"a.example":["pod.internal:8443"]}}"#,
            r#"{"routes":{"bad name":["127.0.0.1:1"]}}"#,
        ] {
            assert!(Table::parse(text.as_bytes()).is_err(), "{text:?}");
        }
    }

    #[test]
    fn round_robin_rotates_the_whole_list() {
        let table = Table::parse(br#"{"routes":{"a.example":["127.0.0.1:1","127.0.0.1:2","127.0.0.1:3"]}}"#).unwrap();
        let (a, b, c) = (addr("127.0.0.1:1"), addr("127.0.0.1:2"), addr("127.0.0.1:3"));
        assert_eq!(table.backends("a.example"), Some(vec![a, b, c]));
        assert_eq!(table.backends("a.example"), Some(vec![b, c, a]));
        assert_eq!(table.backends("a.example"), Some(vec![c, a, b]));
        assert_eq!(table.backends("a.example"), Some(vec![a, b, c]));
    }

    #[test]
    fn round_robin_is_per_host_name() {
        let table = Table::parse(br#"{"routes":{"a.example":["127.0.0.1:1","127.0.0.1:2"],"b.example":["127.0.0.1:3","127.0.0.1:4"]}}"#).unwrap();
        assert_eq!(table.backends("a.example").unwrap()[0], addr("127.0.0.1:1"));
        assert_eq!(table.backends("a.example").unwrap()[0], addr("127.0.0.1:2"));
        assert_eq!(table.backends("b.example").unwrap()[0], addr("127.0.0.1:3"));
    }

    #[test]
    fn a_route_without_backends_is_known_but_empty() {
        let table = Table::parse(br#"{"routes":{"a.example":[]}}"#).unwrap();
        assert_eq!(table.backends("a.example"), Some(Vec::new()));
    }

    #[test]
    fn locality_prefers_local_prefix_pods_with_remote_failover() {
        let table = Table::parse(
            br#"{"routes":{"a.example":["[fd00:1:2:a::1]:8443","[fd00:1:2:b::1]:8443","[fd00:1:2:a::2]:8443","[fd00:1:2:b::2]:8443"]}}"#,
        )
        .unwrap();
        let local = LocalPrefix::parse("fd00:1:2:a::/64").unwrap();
        let first = table.backends_preferring("a.example", Some(local)).unwrap();
        let second = table.backends_preferring("a.example", Some(local)).unwrap();
        assert_eq!(first[0], addr("[fd00:1:2:a::1]:8443"));
        assert_eq!(first[1], addr("[fd00:1:2:a::2]:8443"));
        assert_eq!(first[2], addr("[fd00:1:2:b::1]:8443"));
        assert_eq!(first[3], addr("[fd00:1:2:b::2]:8443"));
        // Second connection rotates both local and remote halves.
        assert_eq!(second[0], addr("[fd00:1:2:a::2]:8443"));
        assert_eq!(second[1], addr("[fd00:1:2:a::1]:8443"));
        assert_eq!(second[2], addr("[fd00:1:2:b::2]:8443"));
        assert_eq!(second[3], addr("[fd00:1:2:b::1]:8443"));
        assert!(LocalPrefix::parse("fd00:1::/48").is_err());
    }

    /// A directory of its own for one test, removed when the test ends.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("fyrtal-edge-{label}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Replaces the file the way the real writer does.
    fn write_atomically(path: &Path, text: &str) {
        let staging = path.with_extension("tmp");
        std::fs::write(&staging, text).unwrap();
        std::fs::rename(&staging, path).unwrap();
    }

    /// Waits for the watcher task to bring the table into the wanted state.
    async fn eventually(routes: &Routes, what: &str, wanted: impl Fn(&Table) -> bool) {
        for _ in 0..500 {
            if wanted(&routes.current()) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the table never showed: {what}");
    }

    #[tokio::test]
    async fn reloads_when_the_file_changes() {
        let dir = TempDir::new("reload");
        let path = dir.0.join("routes.json");
        let routes = Routes::default();
        let watcher = tokio::spawn(Watcher::new(path.clone(), routes.clone()).run(Duration::from_millis(20)));

        // No file yet: an empty table, and the edge keeps going.
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(!routes.current().has_route("a.example"));

        write_atomically(&path, r#"{"routes":{"a.example":["127.0.0.1:1"]},"challenges":{"t1":"k1"}}"#);
        eventually(&routes, "first file", |t| t.has_route("a.example") && t.challenge("t1") == Some("k1")).await;

        // Same length, different content, replaced by rename.
        write_atomically(&path, r#"{"routes":{"b.example":["127.0.0.1:1"]},"challenges":{"t2":"k2"}}"#);
        eventually(&routes, "renamed file", |t| t.has_route("b.example") && !t.has_route("a.example")).await;
        assert_eq!(routes.current().challenge("t1"), None);
        assert_eq!(routes.current().challenge("t2"), Some("k2"));

        // Rewritten in place with another length.
        std::fs::write(&path, r#"{"routes":{"b.example":["127.0.0.1:1"],"c.example":["127.0.0.1:2"]}}"#).unwrap();
        eventually(&routes, "rewritten file", |t| t.has_route("c.example") && t.challenge("t2").is_none()).await;

        // A broken file keeps the last good table.
        write_atomically(&path, "{ this is not json");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(routes.current().has_route("b.example"));
        assert!(routes.current().has_route("c.example"));

        // A good file after a broken one is picked up again.
        write_atomically(&path, r#"{"routes":{"d.example":["127.0.0.1:1"]}}"#);
        eventually(&routes, "repaired file", |t| t.has_route("d.example") && !t.has_route("b.example")).await;

        // A removed file means nothing is routed.
        std::fs::remove_file(&path).unwrap();
        eventually(&routes, "removed file", |t| !t.has_route("d.example")).await;

        // And it comes back when the file does.
        write_atomically(&path, r#"{"routes":{"e.example":["127.0.0.1:1"]}}"#);
        eventually(&routes, "restored file", |t| t.has_route("e.example")).await;

        watcher.abort();
    }

    #[tokio::test]
    async fn a_problem_is_reported_once() {
        let dir = TempDir::new("report");
        let path = dir.0.join("routes.json");
        let mut watcher = Watcher::new(path.clone(), Routes::default());
        watcher.poll().await;
        let first = watcher.problem.clone();
        assert!(first.is_some());
        assert!(!watcher.report(first.clone().unwrap()));
        watcher.poll().await;
        assert_eq!(watcher.problem, first);

        write_atomically(&path, "{}");
        watcher.poll().await;
        assert_eq!(watcher.problem, None);
    }

    #[test]
    fn wildcard_routes_match_single_subdomain_with_exact_precedence() {
        let json = br#"{
            "routes": {
                "*.example.com": ["[::1]:8443"],
                "api.example.com": ["[::2]:8443"]
            }
        }"#;
        let table = Table::parse(json).unwrap();
        assert!(table.has_route("shop.example.com"));
        assert_eq!(table.backends("shop.example.com"), Some(vec!["[::1]:8443".parse().unwrap()]));
        assert_eq!(table.backends("api.example.com"), Some(vec!["[::2]:8443".parse().unwrap()]));
        assert!(!table.has_route("deep.sub.example.com"));
        assert!(!table.has_route("example.com"));
        assert!(Table::parse(br#"{"routes":{"*.com":["[::1]:8443"]}}"#).is_err());
    }
}
