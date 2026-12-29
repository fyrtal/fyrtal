# Pod Runtime Analysis & Hardening Roadmap

Status: working memory and implementation roadmap.

This document records the analysis of Fyrtal's pod runtime (`fyrtal-agent`, `fyrtal-supervisor`, `fyrtal-spec`), the multi-tenant threat model in the current Podman-based architecture, an evaluation of alternative runtimes (Direct OCI, gVisor, Firecracker, `libkrun`), and the phased plan to reduce middleman overhead and harden isolation.

---

## 1. Current Runtime Architecture

- **Host daemon (`fyrtal-agent`)** reconciles desired pod specs, seals secrets at rest (`desired.json` + `host-secrets.key`), installs host `nftables` rules, manages btrfs volumes/snapshots, and spawns detached `fyrtal-supervisor` processes (`process_group(0)`, `KillMode=process`).
- **Per-pod supervisor (`fyrtal-supervisor`)** owns the pod's network namespace (`/run/netns/fy-<id>`, veth `fy<hash>` ↔ `eth0`), dual IPv6 `/128` addressing + CGNAT IPv4 egress, `setns`-injected loopback sockets for `uses` dependencies, TLS 1.3 + Yamux mTLS tunnels, public TLS/HTTP/2 listener, health checks, JSONL logs, Loki forwarding, and cgroup v2 sampling.
- **Container backend (`Runtime` trait → `Podman`)** runs `podman run --replace --pull=never --log-driver=passthrough` with `--cap-drop=all` + 8 capabilities (`chown,dac_override,fowner,fsetid,kill,net_bind_service,setgid,setuid`), `no-new-privileges`, `--pids-limit=4096`, `--init`, and explicit cgroup v2 CPU/memory limits (no swap).

### Fundamental Structural Issues Identified

1. **Uncapped per-pod middleman overhead outside pod cgroups:** Each pod runs 4+ host processes (`fyrtal-supervisor` + foreground Go `podman run` + `conmon` + `catatonit`), while only the container is in the pod cgroup. The scheduler reserves fixed host overhead, not per-pod overhead.
2. **Privilege collapse:** `fyrtal-edge` is unprivileged and only peeks SNI, whereas root-privileged `fyrtal-supervisor` parses untrusted internet TLS/PROXYv2/HTTP2/WebSocket traffic and holds the pod's keys and secrets.
3. **Incomplete multi-tenant containment:** Container UID 0 maps to host UID 0 (no user namespaces), container writable overlayfs has no size quota, there is no cgroup `io.max`, and there is no image garbage collection.
4. **Subprocess-wrapper ownership & abstraction leak:** `conmon` outlives crashed supervisors (risking orphaned containers/netns if a pod is removed after supervisor crash), timed-out `podman exec` calls can leave inner processes running, `net.rs` shells out to `ip` ~16 times per pod start, and `fyrtal-agent` bypassed `Runtime` to call `podman exec` directly.
5. **`setns` loopback injection vs. microVMs:** Binding `localhost:<port>` inside a pod's netns from the host works for containers, not for Firecracker microVMs (which have a separate guest kernel).
6. **File-polling IPC & contended supervisor data plane:** Agent↔supervisor sync relied solely on file polling (2–5s latency), `LogWriter` performed synchronous disk I/O under a `std::sync::Mutex` on Tokio proxy worker threads, and `public.rs` wrapped full connections in a 120s absolute timeout and lacked upstream connection pooling.

---

## 2. Multi-Tenant Threat Model (Current Setup)

### Tier 1: Cross-Tenant Disruption Without Any Exploit
- **Host disk exhaustion:** Uncapped writable container overlayfs (`dd` to `/tmp`) fills `/var/lib/containers` and causes `ENOSPC` for all pods and host daemons.
- **`nf_conntrack` & NAT exhaustion:** All pods share the host's `nf_conntrack` table and single masqueraded IPv4 address. Connection floods drop packets and break `ct state established,related` for every pod on the host. Unblocked outbound port 25 risks host IPv4 blacklisting.
- **Per-UID kernel limit exhaustion:** Without user namespaces, pods share host UID 0 (and common UIDs like `1000`/`999`). Exhausting per-UID `fs.inotify.max_user_instances` (default 128) or keyring quotas breaks other tenants' pods sharing that UID.
- **Supervisor cgroup bypass:** Flooding stdout/stderr, public TLS/HTTP2 connections, outbound mesh streams, or large scrape payloads burns uncapped CPU, RAM, and disk IOPS in the host supervisor.
- **Disk IOPS & NIC saturation:** No cgroup `io.max` and no `tc` bandwidth limits on `fy*` veths allow one pod to starve co-located databases or network traffic.

### Tier 2: Full Host & Cluster Takeover (Kernel or Runtime Bug)
- **Shared kernel + host UID 0 + `CAP_DAC_OVERRIDE`:** Any runtime fd-leak CVE or kernel exploit grants host root access to:
  - `/var/lib/fyrtal/desired.json` + `/var/lib/fyrtal/host-secrets.key` (all tenants' secrets, registry credentials, public TLS keys)
  - `/run/fyrtal/pods/*/env` (plaintext pod secrets)
  - `/var/lib/fyrtal/pods/*/tls/key.pem` (cluster-wide mTLS impersonation)
  - `/var/lib/fyrtal/volumes/*` (all co-located databases)
- **SMT / CPU cache side channels** across co-scheduled threads.

---

## 3. Runtime Options Evaluated

| Option | Host Processes / Pod | Per-Pod RAM Overhead | Fixes Tier 1 DoS | Blocks Kernel 0-Days | Notes |
|---|---|---|---|---|---|
| **A. Direct OCI (`crun` or embedded `youki`/`libcontainer`) + netlink + userns** | 1 (`supervisor`) + app | ~2–5 MiB | Yes (with Phase 1 host caps) | No (shared kernel) | **Lowest overhead & least software.** Deletes `podman`, `conmon`, `catatonit`, `ip`. Uses btrfs subvolume quotas for rootfs + per-pod userns UID ranges. |
| **B. Direct OCI + gVisor (`runsc`)** | 2 (`supervisor` + `runsc`) | ~15–25 MiB | Yes | Strong (user-space kernel) | Drop-in `Runtime` toggle for untrusted app pods; no `/dev/kvm` or ext4 pipeline needed; slower syscall/DB I/O. |
| **C. Stock Firecracker + `jailer` + `virtio-vsock`** | 2 (`supervisor` + `firecracker`; `jailer` execs) + guest `init` | ~25–30 MiB | Yes (native blk/net rate limiters) | Strongest (KVM + `jailer`) | Best isolation for hostile untrusted code. Requires `/dev/kvm`, guest kernel, OCI→ext4 block unpacker, and ~200-line static Rust `fyrtal-init`. |
| **D. Embedded microVM (`libkrun` / `rust-vmm`)** | 1–2 | ~25–35 MiB | Yes | Strong (KVM, wider `virtio-fs`) | Avoids ext4 pipeline via `virtio-fs`, smaller production track record than Firecracker. |
| **Rejected: Forking Firecracker to embed mTLS** | 1 + guest `init` | ~25–30 MiB | Partial | Worse than stock Firecracker | **Rejected:** Still requires guest kernel, ext4 unpacker, and guest `init`; adds ~100k-line VMM fork + userspace TCP stack (`smoltcp`); destroys Firecracker's `jailer`/seccomp boundary by putting internet HTTP/TLS parsing and private keys in the same address space as KVM. |

---

## 4. Phased Implementation Plan

### Phase 1: Host Hardening & Supervisor Fixes (Works Across All Runtimes)
- [x] **Firewall DoS limits (`fyrtal-agent/src/firewall.rs`):** Per-pod `nf_conntrack` caps (`pod_ct_v4`/`pod_ct_v6` dynamic nftables sets), block outbound TCP port 25 by default (opt-in `--pods-allow-smtp`), fix outdated firewall comments.
- [x] **Per-pod network traffic shaping (`fyrtal-supervisor/src/net.rs`):** Best-effort `tc` TBF rate limits on `eth0` (pod egress) and `host_if` (pod ingress), configurable via `--pod-net-mbit` / `FYRTAL_POD_NET_MBIT` (default 250 Mbit/s).
- [x] **Supervisor cgroup caps & proxy hardening:**
  - Move `fyrtal-agent` into an `agent/` leaf cgroup on Linux so delegated `cgroup.subtree_control` can be enabled cleanly.
  - Place `fyrtal-supervisor` into its own capped cgroup (`memory.max`, `memory.swap.max=0`, `cpu.max`, `pids.max`) in `fyrtal-supervisor/src/cgroup.rs` on Linux and clean it up on exit.
  - Fix `Podman::run` so `cpu_limit` applies even when `cpu` is unset.
  - Tighten `scrape.rs` concurrent scrape memory ceiling (`MAX_SCRAPE_CONNECTIONS=8`, `MOST_BYTES=16 MiB`).
  - Fix `public.rs` 120s total-connection timeout (use HTTP/1 header timeout + HTTP/2 keepalive instead of killing active WebSockets/HTTP2) and fix `StreamGuard` early-drop on peer-routed streaming responses.
- [x] **Async, bounded, rate-limited log writer (`fyrtal-supervisor/src/logs.rs`):** Move blocking JSONL writes/rotation off Tokio worker threads onto a dedicated background thread with a bounded 1024-entry queue, dropped-line reporting, and explicit `flush()` on shutdown.
- [x] **Supervisor control socket & orphan cleanup (`fyrtal-supervisor/src/control.rs`, `fyrtal-agent/src/pods.rs`):**
  - Per-pod Unix socket `<runtime_dir>/<pod_id>/control.sock` (`0600`) for `exec` (routed through `Runtime::exec_with_env` with timeout process sweeping) and instant `reload` notifications.
  - Tag and sweep timed-out `Probe::Command` health checks in `supervisor.rs`.
  - Clean up orphaned containers/netns/veth/runtime dirs when a removed pod's supervisor died abnormally.

### Phase 2: Delete the Middleman — Direct OCI Runtime (`crun` / `youki`)
- [x] **Direct OCI image store & hardened Registry v2 puller (`fyrtal-supervisor/src/image.rs`, `fyrtal-agent/src/blobs.rs`, `fyrtal-core/src/registries.rs`):**
  - Content-addressed blobs/layers/manifests under `/var/lib/fyrtal/images`, SHA-256 verification on every blob, Bearer/Basic registry auth, multi-arch manifest list resolution, and zero-byte digest-revalidation hits.
  - Cross-process `flock` singleflight locking per layer digest so concurrent pod starts on the same host never duplicate downloads or unpacks.
  - Hardened against SSRF (validates registry, `WWW-Authenticate` `realm`, and redirect targets), cross-origin `Authorization` leakage on S3/CDN redirects, tar path traversal, and decompression bombs (bounded manifest/blob/unpacked-layer caps).
  - Resilient transfers: idle read timeouts, exponential backoff with `Retry-After` on 429/5xx, and HTTP `Range` resume for partial blobs.
  - Full OCI layer semantics: numeric ownership preservation when root, OCI whiteout conversion (`.wh.<name>` → `char(0,0)`, `.wh..wh..opq` → `trusted.overlay.opaque="y"`), and `USER` resolution from `config.json` + `/etc/passwd`/`/etc/group`.
  - Acceleration: configurable pull-through registry mirrors (`--registry-mirror`), host-to-host Post-Quantum mTLS peer blob cache (`--blob-peer-listen` / `--blob-peers`, queried strictly by `sha256` digest after upstream manifest auth), and control-plane digest/credential preflight (`POST /v1/projects/{name}/images/resolve`).
  - Dual-policy image GC in `fyrtal-agent`: age-based (`--image-gc-hours`, default 24h) + LRU disk budget (`--image-store-max-gb`, default 20 GiB) + stale `image-access` marker cleanup + `podman image prune` for Podman hosts.
- [x] **Direct OCI runtime (`fyrtal-supervisor/src/oci.rs`, `runtime.rs`):** Replaces `podman` + `conmon` + `catatonit` behind the async `Runtime` trait (`--runtime crun|youki`). Supports direct foreground `crun`/`youki run`, cgroup v2 `memory.events` OOM detection, interactive OCI terminals (`fyrtal-agent/src/terminal.rs`), and orphan OCI cleanup.
- [x] **Per-pod user namespaces, hardened seccomp, btrfs rootfs quotas, and `io.max`:** Deterministic non-overlapping 65,536-ID host UID/GID block per pod (enabled by default, `--no-userns` escape hatch, idmapped bind mounts for volumes), explicit `SCMP_ACT_ERRNO` allowlist excluding `io_uring_*`/`userfaultfd`/`bpf`/`ptrace`/`mount`/`keyctl`/`unshare`/`setns`, btrfs subvolume + qgroup limit on writable overlayfs (`--rootfs-pool`, `--rootfs-max-mb` default 1024 MiB), and cgroup v2 `io.max` (`--io-max-mbps` 100 MB/s, `--io-max-iops` 4000).
- [x] **Direct Linux netlink networking (`fyrtal-supervisor/src/netlink.rs`, `net.rs`):** Replaces ~16 sequential `ip` subprocess forks per pod start on Linux with direct `unshare(CLONE_NEWNET)`, bind-mount, and `AF_NETLINK` (`NETLINK_ROUTE`) syscalls including `NLM_F_EXCL` atomic IPv4 route claims.
- [x] **Unprivileged proxy process separation (`fyrtal-supervisor/src/proxy_proc.rs`, `mesh.rs`, `install/host.sh`):** Privileged supervisor pre-binds all host and `setns` loopback listeners, passes FDs to a hidden `fyrtal-supervisor proxy` subprocess dropped to `--proxy-user` (e.g., `fyrtal-proxy`) with `PR_SET_NO_NEW_PRIVS`, keeping internet-facing TLS/HTTP2/mTLS off root and isolated from container secrets (`env`). `install/host.sh` creates `fyrtal-proxy` and supports `--runtime crun`.
- [x] **Data-plane & deploy speed optimizations:**
  - Upstream HTTP/1.1 keep-alive pooling (`LocalPool`, up to 32 idle connections, 60s TTL) and multiplexed h2c session reuse in `fyrtal-supervisor/src/public.rs`.
  - Parallel OCI layer download and extraction (up to 4 concurrent layers with shared token refresh and digest deduplication) in `fyrtal-supervisor/src/image.rs`.
  - Immediate event-driven status pushes via `<runtime_dir>/events.sock` (`UnixDatagram`) on `(phase, health)` transitions and supervisor exit in `fyrtal-supervisor/src/supervisor.rs` and `fyrtal-agent/src/main.rs` (100ms burst coalesce instead of waiting up to 3s).
  - Zero-key pass-through edge throughput hardening (`fyrtal-edge`): multi-threaded Tokio runtime with per-core `SO_REUSEPORT` listeners (`--workers`, `BACKLOG=4096`), 64-shard `PerIp` connection limiter, Linux `splice(2)` zero-copy full-duplex forwarding with coarse atomic idle watchdog, `/64` locality-aware backend preference (`--local-prefix` wired in `install/host.sh`), and CPU-scaled `FYRTAL_PROXY_THREADS` (`2..=4`) for `fyrtal-supervisor proxy`.
  - Mesh & cross-service public proxy throughput (`fyrtal-supervisor/src/mesh.rs`, `public.rs`): 64 KiB bidirectional mesh/WebSocket copy buffers, 1 MiB Yamux stream receive windows (`accept_backlog=512`, listener backlog `1024`), `/64` same-host endpoint preference for outbound mesh and cross-service path routes, pooled HTTP/1.1 keep-alive & multiplexed h2c connections (`PeerPool`, TLS-generation-aware) for cross-service path routing, and `MAX_CONNECTIONS` raised from `1024` to `8192`.

### Phase 3: Optional VM / Sandbox Backend for Untrusted Third-Party Code
- Add **stock Firecracker + `jailer` + `virtio-vsock`** (and/or `runsc`) as an additional `Runtime` backend selectable per service/tier (`isolation: vm`), keeping Option A for databases and trusted services.
- Pair with a minimal static Rust `fyrtal-init` inside the guest for PID 1, `localhost:<port>` vsock forwarding, secrets-in-guest-tmpfs, and `exec`/terminal over vsock.
