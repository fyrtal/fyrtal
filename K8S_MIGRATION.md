# Migrating AWS EKS / Azure AKS Workloads to Fyrtal

Status: strategy & roadmap notes.

This document summarizes Fyrtal's current gaps relative to managed Kubernetes (AWS EKS / Azure AKS), the concrete migration offer for customers, the prioritized pre-launch checklist, and the proposed S3 / Object Storage primitive (`spec.buckets`).

---

## 1. Current Weakest Points (Excluding Cgroups)

### 1.1 Database durability & automated failover (primary production blocker)
- **Done: off-host backups.** `databases.<name>.backup` sends encrypted dumps (AES-256-GCM, per-database key that owners can take away) to any S3-compatible bucket, including on-premises S3 behind a private CA (`caSecret`). Retention keeps the newest backup whatever its age. The work is done by `fyrtal-dbtool`, a static binary the supervisor mounts into the pods that need it, because the official PostgreSQL and Redis images have no HTTP client.
- **Done: WAL archiving and point-in-time recovery** (`pointInTime: true`). PostgreSQL archives every segment (at least once a minute) and each backup adds a base backup. `POST …/databases/{db}/restore {"time": "…"}` replays the log in a temporary PostgreSQL inside the restore job and copies the result over in one transaction, after dumping the current state first.
- **Still missing:** streaming standby replicas and automated failover; restore of Redis from the bucket; a restore that swaps the data directory instead of copying (large databases restore at dump/restore speed).

### 1.2 Developer workflow gap: no `kubectl port-forward` equivalent
- EKS/AKS developers rely heavily on `kubectl port-forward svc/postgres 5432:5432` to connect `psql`, TablePlus, DBeaver, `redis-cli`, and local debuggers to private services.
- **Done:** `fyrtal proxy <project> <service|database|pod> [--port N] [--local N]` listens on the developer's machine and carries each connection through the control plane and the host's agent to the pod's port. Needs a developer's role in the project's environment; every connection is in the audit log.

### 1.3 Team security & enterprise governance
- **Done: SSO** through Google, Microsoft Entra ID (OIDC) and GitHub (OAuth), with domains an organization claims for just-in-time membership and an option to require SSO. Each organization can also connect its own OIDC provider (Okta, Auth0, Keycloak, its own Entra tenant), limited to its claimed domains and to sessions in that organization. Still missing: SAML, SCIM provisioning, and org-enforced 2FA for password users.
- **Done: per-environment RBAC.** Owners cap a member's role per environment (`none` / `viewer` / `developer`); the check sits in front of every project route and applies to API tokens through their creator. Still missing: per-project caps.
- **Done: `uses` is enforced.** The receiving supervisor admits only pods that list the service in `uses` (or route to it), re-checked on every tunnel stream.
- **No per-pod user namespaces or microVM runtime yet:** Container `root` still maps to host UID `0` (held back by dropped capabilities and `no-new-privileges`). Acceptable for single-tenant or trusted clusters; open multi-tenant hosting needs user namespaces or Firecracker.

### 1.4 Missing cloud ecosystem primitives
- **No managed S3-compatible object storage** (see Section 4 below) and no OIDC workload identity for accessing external AWS/Azure resources without static keys.
- **No autoscaling (HPA / scale-to-zero)** and **no ephemeral PR preview environments**.
- **Single-process control plane SPOF:** One `fyrtal-control` binary + one PostgreSQL database. Running workloads keep serving during a control-plane outage, but deploys, cron jobs, ACME renewals, and terminals halt.

### 1.5 Observability & alerting gaps
- **Done: Slack and signed webhooks** for every notice, plus a new notice when a service's public 5xx share passes 5%. Discord works through its Slack-compatible endpoint; PagerDuty's own format is still missing.
- **Done: RED metrics.** The public listener counts requests by status class and time to the answer's head in Prometheus buckets; the console shows rate, 5xx share and p95 on the map, and `GET /v1/projects/{name}/metrics` serves all of it, with connection, byte, CPU and memory figures, in the Prometheus text format. Still L4 only: service-to-service traffic inside the mesh.

---

## 2. What Fyrtal Can Offer EKS / AKS Customers to Migrate

Fyrtal does not compete by replicating all of Kubernetes. It targets the ~80% of EKS/AKS workloads that are standard web apps, APIs, background workers, cron jobs, Postgres, and Redis, offering four advantages AWS and Azure structurally cannot match:

1. **60–80% infrastructure cost reduction + predictable billing:**
   Eliminates EKS/AKS cluster fees, NAT Gateway per-GB charges, per-Ingress ALB/LCU charges, cross-AZ/egress markup, and CloudWatch ingestion fees. Transparent reservation pricing with monthly cost previews before every deploy.
2. **Replace 10+ K8s add-ons with one 40-line spec:**
   Replaces Terraform + EKS/AKS + VPC/NAT + ALB Controller + ExternalDNS + cert-manager + Istio/Linkerd + External Secrets + CloudNativePG with one typed YAML file featuring:
   - Per-project CA + automatic mTLS tunnels
   - Multi-host automatic replica spreading (`spread`, `strict-spread`, `near-db`, `class`)
   - HTTP/2, h2c/gRPC, and zero-trust supervisor path routing (`spec.routes`)
   - Service volumes (`services.<name>.volume`) + read-only `files` and `secretFiles` mounts
   - Managed Postgres & Redis + `beforeDeploy` migrations + cron jobs
3. **Low-friction, zero-downtime migration kit (already built):**
   - `fyrtal import` for rendered Kubernetes YAML (`helm template`, `kustomize build`, `kubectl get -o yaml`) with explicit gap warnings and secret extraction.
   - Bulk secret import (`.env` / JSON).
   - Built-in Postgres live import (`databases/{db}/import`) piping `pg_dump | pg_restore` directly from RDS / Azure Postgres.
   - Zero-downtime TLS cutover via **Delegated DNS-01 ACME** (`_acme-challenge` CNAME) to pre-issue valid certificates before flipping production DNS.
4. **EU data sovereignty & self-hostable escape hatch:**
   Runs on EU bare metal/VPS (Hetzner, OVH, Scaleway) or customer-owned servers under AGPL-3.0—no US hyperscaler lock-in.

---

## 3. Top Priorities Before Going to Market for K8s Migrations

1. **Off-host volume backups + Postgres WAL archiving (PITR)** — removes the #1 blocker ("will I lose my database?").
2. **S3 / Object Storage primitive (`spec.buckets`)** — unblocks app uploads, persistent Loki/metrics storage, and doubles as the off-host backup store.
3. **`fyrtal proxy <service>`** — local port-forwarding over the existing mTLS/agent tunnel to match `kubectl port-forward`.
4. **Enforce `uses` in `mesh.rs` + HTTP status/latency metrics + Slack/Webhook alerts** — low-effort upgrades closing key security and observability gaps.
5. **OIDC SSO (Google / GitHub / Microsoft Entra ID) + per-environment RBAC** — required by most B2B teams migrating off AWS/Azure.

---

## 4. S3 / Object Storage Primitive (`spec.buckets`) — Implemented in Spec & Control Plane

### 4.1 Customer-facing spec & runtime contract

`spec.buckets` supports **both** platform-managed buckets (when `endpoint` is omitted) and **3rd-party S3 providers** (AWS S3, Cloudflare R2, Hetzner Object Storage, Backblaze B2, Scaleway, MinIO) so customers can back up databases natively from day one without waiting for a platform storage cluster:

```yaml
spec:
  secrets: [R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY]
  buckets:
    # 3rd-party S3 (works out of the box on any Fyrtal installation)
    backups:
      endpoint: https://<account>.r2.cloudflarestorage.com
      bucket: my-prod-backups
      region: auto
      prefix: shop/
      accessKeySecret: R2_ACCESS_KEY_ID
      secretKeySecret: R2_SECRET_ACCESS_KEY
      forcePathStyle: true
    # Platform-managed S3 (when operator sets --s3-endpoint)
    uploads:
      public: false
      maxSize: 50Gi
      retentionDays: 30
      corsOrigins:
        - https://app.example.com

  databases:
    main:
      engine: postgres
      storage: 20Gi
      backup:
        bucket: backups       # runs scheduled + on-demand encrypted dumps to S3
        schedule: "0 2 * * *"

  services:
    api:
      image: ghcr.io/acme/api:v1
      uses: [main, uploads]
```

**Automatic credentials & SDK compatibility (zero IAM boilerplate):**
When a service or job lists a bucket in `uses`, Fyrtal automatically generates a scoped access keypair (stored sealed in `internal_secrets`, scoped strictly to that bucket) and injects:

| Variable | Value |
|---|---|
| `<NAME>_ENDPOINT` | Public HTTPS S3 endpoint (e.g. `https://s3.fyrtal.cloud`) so SigV4 presigned URLs work directly in browsers |
| `<NAME>_BUCKET` | Underlying bucket name |
| `<NAME>_ACCESS_KEY_ID` | Scoped access key (secret) |
| `<NAME>_SECRET_ACCESS_KEY` | Scoped secret key (secret) |
| `<NAME>_REGION` | Zone/region identifier (e.g. `eu-de-1`) |

When a service uses **exactly one** bucket, Fyrtal also injects the standard AWS SDK defaults (`AWS_ENDPOINT_URL_S3`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_REGION`, `S3_BUCKET`) unless already set in `env`, so existing S3 code works with zero changes.

**Safety rule (matches volumes):** Removing a bucket from the spec or deleting a project marks the bucket `detached` and revokes app keys, never deleting stored objects as a side effect.

### 4.2 Backend architecture (`BucketBackend` trait)

Do **not** write a distributed erasure-coded storage engine from scratch. Put a small `BucketBackend` interface in `fyrtal-control` with two clean implementations:

#### Implementation 1 (Recommended for self-hosted / bare-metal): **Garage**
- [Garage](https://garagehq.deuxfleurs.fr/) is a lightweight, single-binary **Rust** S3-compatible object store (AGPL-3.0, matching Fyrtal) designed specifically for small/heterogenous bare-metal clusters (3+ nodes, 3x replication, CRDT metadata, no etcd/ZooKeeper).
- `fyrtal-control` calls Garage's Admin HTTP API (`FYRTAL_S3_ADMIN_URL`, `FYRTAL_S3_ADMIN_TOKEN`) to:
  1. Create/lookup the bucket and apply `maxSize` quota (`max_size` in Garage).
  2. Mint a dedicated access key with read/write permission only on that bucket.
  3. Enable/disable anonymous website/read access when `public: true`.
  4. Query current byte usage for billing & Console meters.

#### Implementation 2 (Fastest path for hosted cloud / low bucket-limit providers): **Thin Rust SigV4 Prefix Proxy (`fyrtal-s3`)**
- Many low-cost EU S3 providers (Hetzner Object Storage, Scaleway, Backblaze B2, Cloudflare R2) impose tight limits on buckets or IAM keys per account.
- A ~500-line Rust SigV4 proxy (`fyrtal-s3`) sits in front of **one** upstream provider bucket:
  1. Authenticates the caller's Fyrtal-issued SigV4 access key against Postgres (cached in memory).
  2. Rewrites `/<virtual-bucket>/<key>` → `/<master-bucket>/<project-id>/<virtual-bucket>/<key>` (preserving presigned URLs, multipart uploads, range reads, and CORS).
  3. Enforces `maxSize` quota and `public: true` read-only access.
  4. Re-signs and streams the request directly to the upstream S3 provider (or local disk in dev mode).

### 4.3 Platform-wide synergies
Building `spec.buckets` unlocks three high-value features simultaneously:
1. **Off-host Postgres backups & PITR:** Push encrypted WAL segments + base backups (`wal-g` / `pgBackRest`) to the same S3 backend.
2. **Durable logs & metrics:** Self-hosted Loki (`spec.logs.loki`) or Prometheus/Thanos can store long-term chunks in a Fyrtal bucket instead of local btrfs disks.
3. **Direct browser uploads & static assets:** Presigned `PUT` URLs + `public: true` delivery with zero egress surprises.
