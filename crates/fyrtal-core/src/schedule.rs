//! Placement decisions, as pure functions over a snapshot of the hosts.
//!
//! Scheduling uses a two-phase Filter → Score pipeline:
//! - **Filter (hard constraints):** zone, architecture, compute role, active/seen
//!   status, hardware class, free capacity, volume host pinning, and optional
//!   `strict-spread` anti-affinity.
//! - **Score (soft preferences):** spread replicas of multi-replica services across
//!   distinct hosts by default, bias toward database/dependency locality, and keep
//!   free capacity cleanly balanced.

use std::collections::{BTreeMap, HashSet};
use std::net::Ipv6Addr;

use fyrtal_spec::app::PlacementMode;
use fyrtal_spec::hash::fnv1a;
use uuid::Uuid;

const EPSILON: f64 = 1e-9;

#[derive(Debug, Clone, Copy)]
pub struct Policy {
    /// vCPU sold per hardware thread.
    pub cpu_overcommit: f64,
}

/// What a project or pod needs from its host.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Need {
    pub cpu: f64,
    pub memory_mb: i64,
    pub volume_mb: i64,
}

/// A host with what is already reserved on it.
#[derive(Debug, Clone)]
pub struct HostCap {
    pub id: Uuid,
    pub name: String,
    pub zone: String,
    pub arch: String,
    /// `compute` (runs pods) or `edge` (dedicated decoupled edge node, takes no pods).
    pub role: String,
    /// Operator-assigned labels (e.g. `{"class": "gpu-l4"}`).
    pub labels: BTreeMap<String, String>,
    pub state: String,
    /// Whether the agent has reported recently.
    pub seen: bool,
    pub cpu_threads: i32,
    pub memory_mb: i64,
    pub reserved_cpu: f64,
    pub reserved_memory_mb: i64,
    /// Size of the host's volume pool.
    pub volume_mb: i64,
    pub reserved_volume_mb: i64,
}

/// Share of a volume pool that can be promised to volumes: half is kept for
/// the snapshots a host receives from its peer, and a fifth of the rest stays
/// free, because a copy-on-write filesystem slows down badly when it is full.
const SELLABLE_VOLUME_SHARE: f64 = 0.4;

impl HostCap {
    /// Threads and memory kept for the host's own software.
    fn overhead(&self) -> (i32, i64) {
        let threads = if self.cpu_threads <= 8 { 1 } else { 2 };
        let memory = if self.memory_mb < 16 * 1024 { 1024 } else { 8 * 1024 };
        (threads, memory)
    }

    pub fn sellable_cpu(&self, policy: Policy) -> f64 {
        f64::from((self.cpu_threads - self.overhead().0).max(0)) * policy.cpu_overcommit
    }

    pub fn sellable_memory_mb(&self) -> i64 {
        (self.memory_mb - self.overhead().1).max(0)
    }

    pub fn free_cpu(&self, policy: Policy) -> f64 {
        (self.sellable_cpu(policy) - self.reserved_cpu).max(0.0)
    }

    pub fn free_memory_mb(&self) -> i64 {
        (self.sellable_memory_mb() - self.reserved_memory_mb).max(0)
    }

    pub fn sellable_volume_mb(&self) -> i64 {
        (self.volume_mb as f64 * SELLABLE_VOLUME_SHARE) as i64
    }

    pub fn free_volume_mb(&self) -> i64 {
        (self.sellable_volume_mb() - self.reserved_volume_mb).max(0)
    }

    pub fn accepts_placements(&self) -> bool {
        self.role == "compute" && self.state == "active" && self.seen
    }

    pub fn has_class(&self, class: &str) -> bool {
        self.labels.get("class").is_some_and(|c| c == class)
            || self.labels.get(class).is_some_and(|v| v == "true")
    }

    pub fn fits(&self, need: Need, policy: Policy) -> bool {
        need.cpu <= self.free_cpu(policy) + EPSILON
            && need.memory_mb <= self.free_memory_mb()
            && need.volume_mb <= self.free_volume_mb()
    }
}

/// One pod to place across the hosts of a zone.
#[derive(Debug, Clone)]
pub struct PodNeed {
    pub id: String,
    pub service: String,
    pub cpu: f64,
    pub memory_mb: i64,
    pub volume_mb: i64,
    /// When set, this pod must land on this host (e.g. an existing volume's host).
    pub pinned_host: Option<Uuid>,
    pub placement: PlacementMode,
    pub class: Option<String>,
    /// Services and databases this pod uses (used for locality scoring).
    pub uses: Vec<String>,
    /// Total replicas of this service in the spec.
    pub replicas: u32,
    /// Optional shared host-spreading group (e.g., database primary + read replicas).
    pub spread_group: Option<String>,
}

/// Multi-host Filter → Score placement for a set of pods in one zone.
///
/// Returns `(pod_id -> host_id, chosen_arch)`.
/// `existing_service_hosts` seeds the hosts of already-running kept pods so
/// new replicas spread away from them and respect dependency locality.
pub fn plan_pods(
    hosts: &[HostCap],
    zone: &str,
    arch: Option<&str>,
    pods: &[PodNeed],
    existing_service_hosts: &BTreeMap<String, Vec<Uuid>>,
    policy: Policy,
) -> Result<(BTreeMap<String, Uuid>, String), String> {
    let mut work: Vec<HostCap> = hosts.to_vec();
    let in_zone: Vec<usize> = work.iter().enumerate().filter(|(_, h)| h.zone == zone).map(|(i, _)| i).collect();
    if in_zone.is_empty() {
        return Err(format!("zone {zone:?} does not exist"));
    }

    // Track hosts already running each service/database and database/volume hosts.
    let mut service_hosts: BTreeMap<String, Vec<Uuid>> = existing_service_hosts.clone();
    let mut db_hosts: Vec<Uuid> = Vec::new();
    let mut locked_arch: Option<String> = arch.map(str::to_string);

    // Order pods: pinned/volume pods first, then strict-spread, then the rest.
    let mut order: Vec<usize> = (0..pods.len()).collect();
    order.sort_by_key(|&i| {
        let p = &pods[i];
        let tier = if p.pinned_host.is_some() {
            0
        } else if p.volume_mb > 0 {
            1
        } else if p.placement == PlacementMode::StrictSpread {
            2
        } else {
            3
        };
        (tier, i)
    });

    let mut assigned: BTreeMap<String, Uuid> = BTreeMap::new();
    for idx in order {
        let pod = &pods[idx];
        let need = Need {
            cpu: pod.cpu,
            memory_mb: pod.memory_mb,
            volume_mb: pod.volume_mb,
        };

        // --- Phase 1: Filter ---
        let mut eligible: Vec<usize> = Vec::new();
        if let Some(pin) = pod.pinned_host {
            let Some(hi) = work.iter().position(|h| h.id == pin) else {
                return Err(format!("pod {} is pinned to a host that is no longer registered", pod.service));
            };
            let h = &work[hi];
            if h.zone != zone {
                return Err(format!(
                    "service/database {:?} has a volume on host {:?} in zone {:?}, not {:?}",
                    pod.service, h.name, h.zone, zone
                ));
            }
            if let Some(a) = locked_arch.as_deref() {
                if h.arch != a {
                    return Err(format!(
                        "service/database {:?} is pinned to {} host {:?}, conflicting with architecture {a}",
                        pod.service, h.arch, h.name
                    ));
                }
            }
            if let Some(cls) = pod.class.as_deref() {
                if !h.has_class(cls) {
                    return Err(format!(
                        "service {:?} requires host class {:?}, which its pinned host {:?} does not provide",
                        pod.service, cls, h.name
                    ));
                }
            }
            if !h.fits(need, policy) {
                return Err(format!(
                    "host {:?} has no room for {} ({:.1} vCPU, {} MB memory, {} MB volume)",
                    h.name, pod.service, pod.cpu, pod.memory_mb, pod.volume_mb
                ));
            }
            eligible.push(hi);
        } else {
            let mut active_matching = 0usize;
            let mut class_matching = 0usize;
            for &hi in &in_zone {
                let h = &work[hi];
                if !h.accepts_placements() {
                    continue;
                }
                if locked_arch.as_deref().is_some_and(|a| a != h.arch) {
                    continue;
                }
                active_matching += 1;
                if pod.class.as_deref().is_some_and(|cls| !h.has_class(cls)) {
                    continue;
                }
                class_matching += 1;
                if !h.fits(need, policy) {
                    continue;
                }
                let spread_key = pod.spread_group.as_deref().unwrap_or(&pod.service);
                if pod.placement == PlacementMode::StrictSpread
                    && service_hosts.get(spread_key).is_some_and(|hs| hs.contains(&h.id))
                {
                    continue;
                }
                eligible.push(hi);
            }
            if active_matching == 0 {
                return Err(match locked_arch.as_deref() {
                    Some(a) => format!("zone {zone:?} has no active {a} compute hosts"),
                    None => format!("zone {zone:?} has no active compute hosts"),
                });
            }
            if class_matching == 0 {
                return Err(format!(
                    "zone {zone:?} has no active compute hosts with class {:?}",
                    pod.class.as_deref().unwrap_or("")
                ));
            }
            if eligible.is_empty() {
                if pod.placement == PlacementMode::StrictSpread {
                    return Err(format!(
                        "service {:?} uses strict-spread with {} replicas, but zone {zone:?} does not have enough distinct hosts with capacity",
                        pod.service, pod.replicas
                    ));
                }
                return Err(format!(
                    "no host in zone {zone:?} has room for pod of {:?} ({:.1} vCPU, {} MB memory, {} MB volume)",
                    pod.service, pod.cpu, pod.memory_mb, pod.volume_mb
                ));
            }
        }

        // --- Phase 2: Score ---
        let chosen_idx = eligible
            .into_iter()
            .max_by(|&a, &b| {
                let sa = score_host(&work[a], pod, &service_hosts, &db_hosts);
                let sb = score_host(&work[b], pod, &service_hosts, &db_hosts);
                sa.cmp(&sb).then_with(|| work[b].name.cmp(&work[a].name))
            })
            .expect("eligible is non-empty");

        let chosen = &mut work[chosen_idx];
        chosen.reserved_cpu += pod.cpu;
        chosen.reserved_memory_mb += pod.memory_mb;
        chosen.reserved_volume_mb += pod.volume_mb;
        let host_id = chosen.id;
        if locked_arch.is_none() {
            locked_arch = Some(chosen.arch.clone());
        }
        assigned.insert(pod.id.clone(), host_id);
        service_hosts.entry(pod.service.clone()).or_default().push(host_id);
        if let Some(group) = &pod.spread_group {
            if group != &pod.service {
                service_hosts.entry(group.clone()).or_default().push(host_id);
            }
        }
        if pod.volume_mb > 0 && !db_hosts.contains(&host_id) {
            db_hosts.push(host_id);
        }
    }

    let final_arch = locked_arch.unwrap_or_else(|| {
        in_zone
            .iter()
            .map(|&i| &work[i])
            .find(|h| h.accepts_placements())
            .map(|h| h.arch.clone())
            .unwrap_or_else(|| "amd64".to_string())
    });
    Ok((assigned, final_arch))
}

fn score_host(
    h: &HostCap,
    pod: &PodNeed,
    service_hosts: &BTreeMap<String, Vec<Uuid>>,
    db_hosts: &[Uuid],
) -> i64 {
    let mut score: i64 = 0;

    // 1. Replica spread: strongly avoid co-locating replicas of the same service
    // or spread group (e.g., a database primary and its read replicas).
    let spread_key = pod.spread_group.as_deref().unwrap_or(&pod.service);
    if pod.replicas > 1 && pod.placement != PlacementMode::NearDb {
        let same_count = service_hosts
            .get(spread_key)
            .map(|hs| hs.iter().filter(|&&id| id == h.id).count() as i64)
            .unwrap_or(0);
        score -= same_count * 10_000;
    }

    // 2. Database / dependency locality.
    if pod.placement == PlacementMode::NearDb && db_hosts.contains(&h.id) {
        score += 5_000;
    }
    let deps_here = pod
        .uses
        .iter()
        .filter(|dep| service_hosts.get(*dep).is_some_and(|hs| hs.contains(&h.id)))
        .count() as i64;
    score += deps_here * 200;

    // 3. Capacity balance vs. tight packing.
    let sellable = h.sellable_memory_mb().max(1);
    let free_after = (h.free_memory_mb() - pod.memory_mb).max(0);
    if pod.replicas > 1 {
        // Balance load across hosts when spreading replicas.
        score += (free_after * 100) / sellable;
    } else {
        // Pack single-replica pods tightly to preserve large contiguous blocks for big workloads.
        score += 100 - ((free_after * 100) / sellable);
    }

    score
}

/// What a deploy needs on top of the project's reservation while it runs.
///
/// A service is replaced by starting its new pods next to the old ones, and the
/// old ones of the service before it may still be finishing their requests: so
/// the two largest replacements can be there at once. A job that runs before
/// the deploy runs alone. Each item is (vCPU, memory in MB).
pub fn surge(replacements: &[(f64, i64)], jobs: &[(f64, i64)]) -> (f64, i64) {
    let two_largest = |of: &dyn Fn(&(f64, i64)) -> f64| {
        let mut all: Vec<f64> = replacements.iter().map(of).collect();
        all.sort_by(|a, b| b.total_cmp(a));
        all.iter().take(2).sum::<f64>()
    };
    let largest_job = |of: &dyn Fn(&(f64, i64)) -> f64| jobs.iter().map(of).fold(0.0, f64::max);
    let cpu = two_largest(&|r| r.0).max(largest_job(&|j| j.0));
    let memory = two_largest(&|r| r.1 as f64).max(largest_job(&|j| j.1 as f64));
    (cpu, memory as i64)
}

/// Picks the host for a new project, or explains why none can take it.
///
/// Among hosts that fit, the one left with the least free memory wins. Packing
/// tightly keeps large gaps open elsewhere for large projects.
pub fn choose_host<'a>(
    hosts: &'a [HostCap],
    zone: &str,
    arch: Option<&str>,
    need: Need,
    policy: Policy,
) -> Result<&'a HostCap, String> {
    let Need { cpu, memory_mb, volume_mb } = need;
    let in_zone: Vec<&HostCap> = hosts.iter().filter(|h| h.zone == zone).collect();
    if in_zone.is_empty() {
        return Err(format!("zone {zone:?} does not exist"));
    }
    let candidates: Vec<&HostCap> = in_zone
        .into_iter()
        .filter(|h| h.accepts_placements() && arch.is_none_or(|a| a == h.arch))
        .collect();
    if candidates.is_empty() {
        return Err(match arch {
            Some(a) => format!("zone {zone:?} has no active {a} hosts"),
            None => format!("zone {zone:?} has no active hosts"),
        });
    }

    let best = candidates
        .iter()
        .filter(|h| h.fits(need, policy))
        .min_by(|a, b| {
            let left_a = a.free_memory_mb() - memory_mb;
            let left_b = b.free_memory_mb() - memory_mb;
            left_a.cmp(&left_b).then_with(|| a.name.cmp(&b.name))
        });
    if let Some(host) = best {
        return Ok(host);
    }

    let largest = largest_fit(&candidates, policy).expect("candidates is not empty");
    let most_volume = candidates.iter().map(|h| h.free_volume_mb()).max().unwrap_or(0);
    Err(format!(
        "no host in zone {zone:?} can take {cpu} vCPU, {memory_mb} MB of memory and {volume_mb} MB of volumes; \
         the largest project that fits is {:.1} vCPU and {} MB of memory, with at most {most_volume} MB of volumes",
        largest.0, largest.1
    ))
}

/// Free capacity of the host with the most free memory: the largest project that
/// still fits somewhere. Total free capacity would be misleading, because a
/// project cannot be split across hosts.
pub fn largest_fit(hosts: &[&HostCap], policy: Policy) -> Option<(f64, i64)> {
    hosts
        .iter()
        .filter(|h| h.accepts_placements())
        .max_by_key(|h| h.free_memory_mb())
        .map(|h| (h.free_cpu(policy), h.free_memory_mb()))
}

/// Parses a pod prefix such as `fd00:f::/64`. Only /64 is supported.
pub fn parse_prefix(text: &str) -> Result<Ipv6Addr, String> {
    let (addr, len) = text
        .split_once('/')
        .ok_or_else(|| format!("pod prefix {text:?} must look like fd00:f::/64"))?;
    if len != "64" {
        return Err(format!("pod prefix {text:?} must be a /64"));
    }
    let addr: Ipv6Addr = addr
        .parse()
        .map_err(|_| format!("pod prefix {text:?} is not an IPv6 prefix"))?;
    if u128::from(addr) & 0xffff_ffff_ffff_ffff != 0 {
        return Err(format!("pod prefix {text:?} has bits set beyond /64"));
    }
    Ok(addr)
}

/// Gives a pod an address inside the host's /64.
///
/// The address is derived from the pod id, so it is the same every time for the
/// same pod. Low addresses are skipped: they are conventionally routers and hosts.
pub fn allocate_address(prefix: Ipv6Addr, pod_id: &str, taken: &HashSet<Ipv6Addr>) -> Ipv6Addr {
    let base = u128::from(prefix);
    let mut attempt = 0u32;
    loop {
        let seed = if attempt == 0 {
            pod_id.to_string()
        } else {
            format!("{pod_id}#{attempt}")
        };
        let suffix = fnv1a(seed.as_bytes());
        let addr = Ipv6Addr::from(base | u128::from(suffix));
        if suffix > 0xffff && !taken.contains(&addr) {
            return addr;
        }
        attempt += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_deploy_needs_room_for_what_runs_side_by_side() {
        assert_eq!(surge(&[], &[]), (0.0, 0));
        // One service replaced: its new pods next to its old ones.
        assert_eq!(surge(&[(1.0, 512)], &[]), (1.0, 512));
        // Three: the two largest can overlap, the third cannot.
        assert_eq!(surge(&[(0.5, 256), (2.0, 1024), (1.0, 2048)], &[]), (3.0, 3072));
        // Jobs run one at a time and before any service is replaced.
        assert_eq!(surge(&[(0.5, 256)], &[(1.0, 128), (0.25, 4096)]), (1.0, 4096));
    }

    const POLICY: Policy = Policy { cpu_overcommit: 2.0 };

    fn host(name: &str, threads: i32, memory_mb: i64, reserved_cpu: f64, reserved_mem: i64) -> HostCap {
        HostCap {
            id: Uuid::new_v4(),
            name: name.to_string(),
            zone: "eu-de-1".to_string(),
            arch: "amd64".to_string(),
            role: "compute".to_string(),
            labels: BTreeMap::new(),
            state: "active".to_string(),
            seen: true,
            cpu_threads: threads,
            memory_mb,
            reserved_cpu,
            reserved_memory_mb: reserved_mem,
            volume_mb: 1_000_000,
            reserved_volume_mb: 0,
        }
    }

    fn need(cpu: f64, memory_mb: i64) -> Need {
        Need { cpu, memory_mb, volume_mb: 0 }
    }

    #[test]
    fn sellable_capacity_matches_the_price_calculation() {
        // The AX102 from BILLING.md: 32 threads, 128 GB.
        let h = host("a", 32, 128 * 1024, 0.0, 0);
        assert_eq!(h.sellable_cpu(POLICY), 60.0);
        assert_eq!(h.sellable_memory_mb(), 120 * 1024);
    }

    #[test]
    fn packs_onto_the_tightest_host_that_fits() {
        let hosts = [
            host("big", 32, 128 * 1024, 0.0, 0),
            host("tight", 32, 128 * 1024, 40.0, 100 * 1024),
        ];
        let chosen = choose_host(&hosts, "eu-de-1", None, need(2.0, 4096), POLICY).unwrap();
        assert_eq!(chosen.name, "tight");
        let chosen = choose_host(&hosts, "eu-de-1", None, need(2.0, 30 * 1024), POLICY).unwrap();
        assert_eq!(chosen.name, "big", "does not fit on the tight host");
    }

    #[test]
    fn a_project_is_never_split_across_hosts() {
        // 10 vCPU free in total, but 5 on each host.
        let hosts = [
            host("a", 8, 64 * 1024, 9.0, 0),
            host("b", 8, 64 * 1024, 9.0, 0),
        ];
        let err = choose_host(&hosts, "eu-de-1", None, need(8.0, 1024), POLICY).unwrap_err();
        assert!(err.contains("largest project that fits is 5.0 vCPU"), "{err}");
    }

    #[test]
    fn volumes_must_fit_in_the_sellable_part_of_the_pool() {
        let mut h = host("a", 32, 128 * 1024, 0.0, 0);
        h.volume_mb = 1000;
        assert_eq!(h.sellable_volume_mb(), 400);
        h.reserved_volume_mb = 300;
        let hosts = [h];
        let with_volume = |volume_mb| Need { cpu: 1.0, memory_mb: 1024, volume_mb };
        assert!(choose_host(&hosts, "eu-de-1", None, with_volume(100), POLICY).is_ok());
        let err = choose_host(&hosts, "eu-de-1", None, with_volume(101), POLICY).unwrap_err();
        assert!(err.contains("at most 100 MB of volumes"), "{err}");
    }

    #[test]
    fn a_host_without_a_volume_pool_takes_only_projects_without_volumes() {
        let mut h = host("a", 32, 128 * 1024, 0.0, 0);
        h.volume_mb = 0;
        let hosts = [h];
        assert!(choose_host(&hosts, "eu-de-1", None, need(1.0, 1024), POLICY).is_ok());
        assert!(choose_host(&hosts, "eu-de-1", None, Need { cpu: 1.0, memory_mb: 1024, volume_mb: 1 }, POLICY).is_err());
    }

    #[test]
    fn skips_hosts_that_do_not_accept_placements() {
        let mut cordoned = host("a", 32, 128 * 1024, 0.0, 0);
        cordoned.state = "cordoned".to_string();
        let mut silent = host("b", 32, 128 * 1024, 0.0, 0);
        silent.seen = false;
        let err = choose_host(&[cordoned, silent], "eu-de-1", None, need(1.0, 1024), POLICY).unwrap_err();
        assert!(err.contains("no active hosts"), "{err}");
    }

    #[test]
    fn respects_zone_and_architecture() {
        let mut arm = host("arm", 32, 128 * 1024, 0.0, 0);
        arm.arch = "arm64".to_string();
        let hosts = [host("amd", 32, 128 * 1024, 0.0, 0), arm];
        assert_eq!(choose_host(&hosts, "eu-de-1", Some("arm64"), need(1.0, 1024), POLICY).unwrap().name, "arm");
        assert!(choose_host(&hosts, "us-east-1", None, need(1.0, 1024), POLICY).unwrap_err().contains("does not exist"));
        let only_amd = [host("amd", 32, 128 * 1024, 0.0, 0)];
        assert!(choose_host(&only_amd, "eu-de-1", Some("arm64"), need(1.0, 1024), POLICY).unwrap_err().contains("no active arm64 hosts"));
    }

    #[test]
    fn parses_prefixes() {
        assert_eq!(parse_prefix("fd00:f::/64"), Ok("fd00:f::".parse().unwrap()));
        assert!(parse_prefix("fd00:f::").is_err());
        assert!(parse_prefix("fd00:f::/48").is_err());
        assert!(parse_prefix("fd00:f::1/64").is_err());
    }

    #[test]
    fn addresses_are_stable_inside_the_prefix_and_unique() {
        let prefix: Ipv6Addr = "fd00:f::".parse().unwrap();
        let mut taken = HashSet::new();
        let a = allocate_address(prefix, "api-0123456789", &taken);
        assert_eq!(a, allocate_address(prefix, "api-0123456789", &taken));
        assert_eq!(u128::from(a) >> 64, u128::from(prefix) >> 64);
        taken.insert(a);
        let again = allocate_address(prefix, "api-0123456789", &taken);
        assert_ne!(a, again, "a taken address is not handed out twice");
        assert_eq!(u128::from(again) >> 64, u128::from(prefix) >> 64);
    }

    fn pod_need(id: &str, service: &str, replicas: u32, placement: PlacementMode) -> PodNeed {
        PodNeed {
            id: id.into(),
            service: service.into(),
            cpu: 0.5,
            memory_mb: 512,
            volume_mb: 0,
            pinned_host: None,
            placement,
            class: None,
            uses: Vec::new(),
            replicas,
            spread_group: None,
        }
    }

    #[test]
    fn multi_host_scheduler_spreads_replicas_and_skips_edge_nodes() {
        let mut edge = host("edge-1", 8, 16 * 1024, 0.0, 0);
        edge.role = "edge".to_string();
        let h1 = host("h1", 16, 64 * 1024, 0.0, 0);
        let h2 = host("h2", 16, 64 * 1024, 0.0, 0);
        let hosts = [edge.clone(), h1.clone(), h2.clone()];

        let pods = vec![
            pod_need("api-1", "api", 2, PlacementMode::Spread),
            pod_need("api-2", "api", 2, PlacementMode::Spread),
        ];
        let (placed, arch) = plan_pods(&hosts, "eu-de-1", None, &pods, &BTreeMap::new(), POLICY).unwrap();
        assert_eq!(arch, "amd64");
        assert_ne!(placed["api-1"], placed["api-2"], "replicas spread across distinct compute hosts");
        assert_ne!(placed["api-1"], edge.id, "dedicated edge node never receives pods");
        assert_ne!(placed["api-2"], edge.id, "dedicated edge node never receives pods");
    }

    #[test]
    fn strict_spread_rejects_when_zone_has_too_few_hosts() {
        let h1 = host("h1", 16, 64 * 1024, 0.0, 0);
        let h2 = host("h2", 16, 64 * 1024, 0.0, 0);
        let pods = vec![
            pod_need("api-1", "api", 3, PlacementMode::StrictSpread),
            pod_need("api-2", "api", 3, PlacementMode::StrictSpread),
            pod_need("api-3", "api", 3, PlacementMode::StrictSpread),
        ];
        let err = plan_pods(&[h1, h2], "eu-de-1", None, &pods, &BTreeMap::new(), POLICY).unwrap_err();
        assert!(err.contains("strict-spread"), "{err}");
    }

    #[test]
    fn near_db_colocates_and_class_filters_hardware() {
        let h1 = host("h1", 16, 64 * 1024, 0.0, 0);
        let mut gpu = host("gpu-1", 16, 64 * 1024, 0.0, 0);
        gpu.labels.insert("class".into(), "gpu-l4".into());
        let mut db = pod_need("db-1", "main", 1, PlacementMode::NearDb);
        db.volume_mb = 10_000;
        db.pinned_host = Some(h1.id);
        let mut web = pod_need("web-1", "web", 2, PlacementMode::NearDb);
        web.uses = vec!["main".into()];
        let mut trainer = pod_need("train-1", "trainer", 1, PlacementMode::Spread);
        trainer.class = Some("gpu-l4".into());

        let (placed, _) = plan_pods(&[h1.clone(), gpu.clone()], "eu-de-1", None, &[db, web, trainer], &BTreeMap::new(), POLICY).unwrap();
        assert_eq!(placed["db-1"], h1.id);
        assert_eq!(placed["web-1"], h1.id, "near-db prefers the DB host");
        assert_eq!(placed["train-1"], gpu.id, "class selects matching hardware");
    }

    #[test]
    fn database_read_replicas_spread_away_from_primary_and_each_other() {
        let h1 = host("h1", 16, 64 * 1024, 0.0, 0);
        let h2 = host("h2", 16, 64 * 1024, 0.0, 0);
        let h3 = host("h3", 16, 64 * 1024, 0.0, 0);
        let mut primary = pod_need("main-primary", "main", 3, PlacementMode::Spread);
        primary.volume_mb = 10_240;
        primary.spread_group = Some("main".into());
        let mut rep0 = pod_need("main-read-0", "main-read", 3, PlacementMode::Spread);
        rep0.volume_mb = 10_240;
        rep0.uses = vec!["main".into()];
        rep0.spread_group = Some("main".into());
        let mut rep1 = pod_need("main-read-1", "main-read", 3, PlacementMode::Spread);
        rep1.volume_mb = 10_240;
        rep1.uses = vec!["main".into()];
        rep1.spread_group = Some("main".into());

        let (placed, _) = plan_pods(&[h1, h2, h3], "eu-de-1", None, &[primary, rep0, rep1], &BTreeMap::new(), POLICY).unwrap();
        let distinct: std::collections::HashSet<Uuid> = placed.values().copied().collect();
        assert_eq!(distinct.len(), 3, "primary and both read replicas must spread across 3 distinct hosts: {placed:?}");
    }
}
