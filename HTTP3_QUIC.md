# HTTP/3 (QUIC) Architecture & Implementation Note

Status: implemented (`fyrtal-edge` zero-key QUIC Initial SNI + stateless 20-byte `QUIC-LB` SCID pass-through + signed UDP envelopes; `fyrtal-supervisor` `quinn` + `h3` termination with `Alt-Svc: h3=":443"; ma=86400` and live cert/key hot-reload).

This note captures how Fyrtal can support **HTTP/3 over QUIC (UDP :443)** while preserving Fyrtal's core security invariant: **`fyrtal-edge` holds zero customer TLS private keys**, and all public traffic remains encrypted end-to-end from the browser to the target pod's `fyrtal-supervisor proxy` over an untrusted public host network.

---

## 1. Security Constraint

- Hosts communicate over public routed IPv6, not a trusted private VPC.
- `fyrtal-edge` must **never** terminate customer TLS or store customer private keys.
- Therefore, HTTP/3 must use **zero-key QUIC pass-through** (RFC 9001 Initial packet inspection + IETF `QUIC-LB` stateless Connection ID routing), with full QUIC/TLS 1.3 + HTTP/3 termination inside the unprivileged `fyrtal-supervisor proxy` subprocess (`public.rs`).

---

## 2. End-to-End Packet Flow

```text
Browser ──QUIC / UDP :443──▶ fyrtal-edge (no customer keys)
                               │  1. Initial packet: unwrap RFC 9001 Initial obfuscation
                               │     using public salt + DCID → parse ClientHello SNI
                               │  2. 1-RTT / Handshake: decode pod routing tag from
                               │     Server CID (SCID) using cluster `edge.key`
                               │  3. Wrap UDP datagram in signed client-IP envelope
                               ▼
                        pod fyrtal-supervisor proxy (:8443/udp, quinn + h3)
                               │  4. Verify signed envelope → extract real client IP
                               │  5. Decrypt QUIC / TLS 1.3 with pod's public cert
                               │  6. Issue SCIDs embedding encrypted pod routing tag
                               │  7. Decode HTTP/3 → feed into existing `route()`,
                               │     `LocalPool`, and `PeerPool`
                               ▼
                        your container (HTTP/1.1 or h2c)
```

### Step-by-Step Protocol Mechanics

1. **Discovery (`Alt-Svc`):**
   - Over existing TCP/HTTPS (`public.rs`), attach `Alt-Svc: h3=":443"; ma=86400` on responses (when HTTP/3 is enabled).
   - Browsers automatically probe and upgrade subsequent requests to UDP port 443, falling back silently to HTTP/2 over TCP if a corporate firewall blocks UDP.

2. **QUIC Initial Packet → SNI Extraction (`fyrtal-edge`, no TLS keys):**
   - Per RFC 9001 §5.2, QUIC v1 Initial packets are obfuscated using HKDF over a **public fixed salt** (`0x38762cf7f55934b34d179ae6a4c80cadccbb7f0a`) and the client's Destination Connection ID (DCID) — not the server's private key.
   - `fyrtal-edge` derives the client Initial key/IV/HP key using `ring` (already a dependency of `fyrtal-edge`), removes header protection, decrypts the Initial payload, reassembles `CRYPTO` frames, and hands the `ClientHello` to the existing `sni::find()` parser.
   - **Post-quantum `ClientHello` fragmentation:** Modern browsers (e.g., Chrome with `X25519MLKEM768`) send `ClientHello`s >1200 bytes that span 2–3 Initial datagrams. `fyrtal-edge` must keep a small, bounded, short-TTL (e.g., 2s) reassembly cache keyed by `(client_addr, dcid)` holding up to 4 Initial packets until SNI is resolved, then flush all buffered Initial packets to the chosen backend pod.
   - Backend selection reuses `Table::backends_preferring(host, local_prefix)` so co-located `/64` pods are preferred first.

3. **Subsequent Packets → Stateless CID Routing (`QUIC-LB`):**
   - Once the pod's QUIC server (`quinn`) accepts the connection, it issues **Server Connection IDs (SCIDs)** containing an encrypted routing tag (e.g., 16-byte SCID = `[1B config/version | 12B encrypted (pod_ipv6_low64 + routing_nonce) | 3B tag]` encrypted with `edge.key`, which both `fyrtal-edge` and pods already share for PROXYv2).
   - Every Handshake and 1-RTT packet carries the SCID in plaintext in the QUIC short header.
   - `fyrtal-edge` decrypts the SCID tag with `edge.key` and routes the datagram **statelessly** to `[host_or_pod_ipv6]:8443` — surviving NAT rebinding and mobile Wi-Fi↔5G QUIC connection migration with zero shared edge state.
   - *(If routing across multiple `/64` prefixes, encode a compact 4–8 byte pod index/hash looked up in `routes.json`, or embed the full 16-byte IPv6 address in an 18–20 byte SCID — QUIC allows CIDs up to 20 bytes!)*
     - **Cleanest design:** Use a **20-byte SCID** = `2B version/flags + 16B AES-128-ECB/XTS-or-stream-masked pod IPv6 + 2B random/nonce` (or 16B ChaCha20-encrypted pod IPv6 keyed by `edge.key` + 4B nonce). Since `fyrtal-edge` can decrypt the exact 16-byte pod IPv6 directly from the 20-byte SCID, routing is 100% stateless and works even across route reloads! Validate the decoded IPv6 against the set of known backend IPs in `routes.json` before forwarding so attackers cannot use `fyrtal-edge` as an open UDP reflector.

4. **Client IP Forwarding & Return Path (Signed UDP Envelope):**
   - Unlike TCP (one PROXYv2 header at connection start), UDP is datagram-oriented and supports IP migration mid-connection.
   - Between `fyrtal-edge` and `pod:8443/udp`, wrap each datagram in a compact signed header (e.g., 48 bytes):
     - Magic/version (2B) + client IPv6/IPv4-mapped (16B) + client port (2B) + timestamp (8B) + HMAC-SHA256 truncated to 16B (keyed by `edge.key`) + reserved (4B) + raw QUIC UDP payload.
   - **MTU budget:** Set `max_udp_payload_size = 1200` on `quinn` (QUIC's standard guaranteed minimum MTU). `1200 + 48 = 1248` bytes, safely below the 1280-byte IPv6 minimum MTU with zero fragmentation.
   - On the return path (`pod:8443/udp → fyrtal-edge`), the pod sends back the same envelope (or `fyrtal-edge` tracks the backend↔client mapping on its local ephemeral UDP socket) and `fyrtal-edge` strips the header and sends the raw QUIC packet back to `client_ip:client_port` from UDP `:443`.
   - Using one shared backend UDP socket (or per-worker UDP socket) on `fyrtal-edge` with the envelope carrying `client_ip:client_port` on **both directions** keeps `fyrtal-edge` nearly stateless even on the return path (no per-connection NAT table needed on `fyrtal-edge`!).

---

## 3. Security & DDoS Hardening

- **Anti-amplification (RFC 9000 §8.1):**
  - Drop Initial packets smaller than 1200 bytes at `fyrtal-edge` (RFC requirement).
  - Never send more than 3× received bytes before address validation (enforced by `quinn` on the pod, and optionally via stateless QUIC `Retry` tokens issued at `fyrtal-edge` under flood conditions using `edge.key`).
- **Open-reflector prevention:**
  - When `fyrtal-edge` decodes a pod IPv6 from a 1-RTT SCID, verify the IP is currently in the active `routes.json` backend set before forwarding.
- **Per-IP UDP rate limiting:**
  - Add a sharded token-bucket per-IP limiter (same 64-shard pattern as `PerIp` in `serve.rs`) for Initial packets and unknown CIDs so UDP floods cannot exhaust pod CPU.
- **Envelope replay window:**
  - Pods reject UDP envelopes with invalid HMAC or timestamp skew > `SIGNATURE_AGE` (120s), matching TCP PROXYv2 verification in `public.rs`.
- **Privilege separation preserved:**
  - Privileged `fyrtal-supervisor` binds `[service_addr]:8443/udp` and passes the UDP socket FD to the unprivileged `fyrtal-supervisor proxy` subprocess alongside the existing TCP public listener FD (`proxy_proc.rs`).

---

## 4. Performance & Operational Tradeoffs

| Area | Detail |
|---|---|
| **Biggest wins** | Mobile/wireless users, lossy networks, high-RTT regions: eliminates TCP head-of-line blocking across concurrent requests, faster handshake / 0-RTT resumption, seamless Wi-Fi↔5G migration. |
| **CPU cost** | **~2–3× higher CPU/byte than TCP + Linux `splice(2)`.** Kernel `splice(2)` does not apply to UDP. Mitigate with per-core `SO_REUSEPORT` UDP workers + Linux `recvmmsg`/`sendmmsg` batching on `fyrtal-edge`, and `quinn`'s UDP GSO/GRO (`UDP_SEGMENT`/`UDP_GRO`) on Linux pods. |
| **Binary size** | Adding `quinn` + `h3` + `h3-quinn` to `fyrtal-supervisor` adds ~1.5–2 MiB to the static binary. `fyrtal-edge` needs **zero new crates** (`ring` + `socket2` + `tokio` are already present). |
| **Firewall changes** | Open UDP `:443` on edge hosts and allow UDP `:8443` from edge hosts to pods in `fyrtal-agent/src/firewall.rs` and host firewall setup. |
| **When to build** | High value if end users hit `fyrtal-edge` directly (especially global/mobile traffic). Low priority if traffic enters through Cloudflare/Fastly (which already terminate HTTP/3 at the CDN edge). |

---

## 5. Phased Implementation Plan

### Phase A: Pod-Side QUIC + HTTP/3 (`fyrtal-supervisor`)
- [ ] Add `quinn`, `h3`, `h3-quinn` to `crates/fyrtal-supervisor/Cargo.toml` (sharing existing `rustls` `ServerConfig` + SNI resolver from `public.rs` with ALPN `b"h3"`).
- [ ] Bind `[service_addr]:8443/udp` in `mesh::bind_listeners` and inherit the UDP FD in `proxy_proc.rs` (`ProxyConfig.public_udp_fd`).
- [ ] Implement a custom `quinn::AsyncUdpSocket` wrapper that unwraps/verifies incoming signed UDP envelopes (setting the real client `SocketAddr` for `quinn` and `X-Forwarded-For`) and wraps outgoing QUIC datagrams back to the originating `fyrtal-edge`.
- [ ] Implement a custom `quinn::ConnectionIdGenerator` emitting 20-byte SCIDs with the pod's IPv6 encrypted under `edge.key` (rotating seamlessly when `edge.key` reloads).
- [ ] Feed decoded `h3` requests directly into the existing `public::forward` / `route` / `LocalPool` / `PeerPool` pipeline (no duplicated routing logic).
- [ ] Emit `Alt-Svc: h3=":443"; ma=86400` on TCP HTTPS responses when HTTP/3 is active.

### Phase B: Edge-Side Zero-Key QUIC Router (`fyrtal-edge`)
- [ ] Add `crates/fyrtal-edge/src/quic.rs`:
  - RFC 9001 v1 Initial packet header-protection removal & AES-128-GCM decryption using `ring` to extract `CRYPTO` frames → existing `sni::find()`.
  - Bounded short-TTL Initial reassembly buffer (up to 4 datagrams/DCID) for fragmented post-quantum `ClientHello`s.
  - Stateless 20-byte SCID decryption using `edge.key` + active backend set validation.
  - Signed UDP envelope encode/decode matching `fyrtal-supervisor`.
- [ ] Add per-core `SO_REUSEPORT` UDP `:443` worker loops (opt-in `--http3` / `FYRTAL_EDGE_HTTP3`, or enabled by default once tested) + sharded per-IP Initial rate limiter.
- [ ] Optional Linux optimization: `recvmmsg` / `sendmmsg` batching on the edge UDP hot loop.

### Phase C: Host Firewall & End-to-End Verification
- [ ] Allow UDP `:8443` edge→pod in `crates/fyrtal-agent/src/firewall.rs` (matching TCP `:8443` rules).
- [ ] Add integration test driving a real `quinn` + `h3` client through `fyrtal-edge` UDP `:443` → `fyrtal-supervisor` UDP `:8443` → local HTTP/1.1 app, verifying SNI routing, `X-Forwarded-For`, connection migration (client port change mid-connection), and zero private keys on `fyrtal-edge`.
