//! The control plane's database: schema and the queries shared between handlers.

use anyhow::Result;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use crate::schedule::HostCap;

/// A host that has not reported for this long does not receive new projects.
pub const HOST_SEEN_WITHIN_SECS: i64 = 30;

/// Applied on every start. Statements are idempotent; real migrations come later.
const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS organizations (
        id          uuid PRIMARY KEY,
        name        text NOT NULL UNIQUE,
        created_at  timestamptz NOT NULL DEFAULT now()
    )",
    "CREATE TABLE IF NOT EXISTS hosts (
        id            uuid PRIMARY KEY,
        name          text NOT NULL UNIQUE,
        zone          text NOT NULL,
        arch          text NOT NULL,
        state         text NOT NULL DEFAULT 'active',
        cpu_threads   int NOT NULL,
        memory_mb     bigint NOT NULL,
        volume_mb     bigint NOT NULL DEFAULT 0,
        pod_prefix    text NOT NULL,
        agent_version text NOT NULL DEFAULT '',
        generation    bigint NOT NULL DEFAULT 0,
        last_seen_at  timestamptz,
        created_at    timestamptz NOT NULL DEFAULT now()
    )",
    "CREATE TABLE IF NOT EXISTS tokens (
        id          uuid PRIMARY KEY,
        hash        text NOT NULL UNIQUE,
        kind        text NOT NULL,
        role        text NOT NULL,
        name        text NOT NULL,
        org_id      uuid REFERENCES organizations(id) ON DELETE CASCADE,
        host_id     uuid REFERENCES hosts(id) ON DELETE CASCADE,
        created_at  timestamptz NOT NULL DEFAULT now()
    )",
    "CREATE TABLE IF NOT EXISTS projects (
        id          uuid PRIMARY KEY,
        org_id      uuid NOT NULL REFERENCES organizations(id),
        name        text NOT NULL,
        host_id     uuid REFERENCES hosts(id),
        revision    int NOT NULL DEFAULT 0,
        cpu         double precision NOT NULL DEFAULT 0,
        memory_mb   bigint NOT NULL DEFAULT 0,
        volume_mb   bigint NOT NULL DEFAULT 0,
        created_at  timestamptz NOT NULL DEFAULT now(),
        UNIQUE (org_id, name)
    )",
    "CREATE TABLE IF NOT EXISTS revisions (
        project_id  uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        number      int NOT NULL,
        spec        text NOT NULL,
        created_by  uuid,
        created_at  timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (project_id, number)
    )",
    "CREATE TABLE IF NOT EXISTS pods (
        id          text PRIMARY KEY,
        project_id  uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        host_id     uuid NOT NULL REFERENCES hosts(id),
        service     text NOT NULL,
        idx         int NOT NULL,
        revision    int NOT NULL,
        address     text NOT NULL,
        spec        jsonb NOT NULL,
        status      jsonb,
        status_at   timestamptz,
        created_at  timestamptz NOT NULL DEFAULT now(),
        UNIQUE (host_id, address)
    )",
    // Added with identities. `ca_key` is sealed with the master key.
    "ALTER TABLE projects ADD COLUMN IF NOT EXISTS ca_cert text",
    "ALTER TABLE projects ADD COLUMN IF NOT EXISTS ca_key text",
    "ALTER TABLE pods ADD COLUMN IF NOT EXISTS service_address text",
    "CREATE UNIQUE INDEX IF NOT EXISTS pods_host_service_address ON pods (host_id, service_address)",
    // Added with secrets. `secret_key` is the project's own key, sealed with the
    // master key; `secrets.value` is sealed with the project's key.
    "ALTER TABLE projects ADD COLUMN IF NOT EXISTS secret_key text",
    "CREATE TABLE IF NOT EXISTS secrets (
        project_id  uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        name        text NOT NULL,
        value       text NOT NULL,
        version     int NOT NULL,
        updated_by  uuid,
        updated_at  timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (project_id, name)
    )",
    // Added with volumes and databases.
    // A volume belongs to a project and outlives the pods that mount it. It is
    // never deleted as a side effect: when nothing uses it, it becomes 'detached'.
    "CREATE TABLE IF NOT EXISTS volumes (
        id          text PRIMARY KEY,
        project_id  uuid REFERENCES projects(id) ON DELETE SET NULL,
        name        text NOT NULL,
        host_id     uuid NOT NULL REFERENCES hosts(id),
        size_mb     bigint NOT NULL,
        state       text NOT NULL DEFAULT 'attached',
        status      jsonb,
        status_at   timestamptz,
        created_at  timestamptz NOT NULL DEFAULT now()
    )",
    // S3-compatible object storage buckets declared in specs (platform-managed or 3rd-party).
    // Like volumes, buckets are marked 'detached' rather than deleted when removed from a spec.
    "CREATE TABLE IF NOT EXISTS buckets (
        id           text PRIMARY KEY,
        project_id   uuid REFERENCES projects(id) ON DELETE SET NULL,
        name         text NOT NULL,
        external     boolean NOT NULL DEFAULT false,
        endpoint     text NOT NULL DEFAULT '',
        bucket_name  text NOT NULL DEFAULT '',
        region       text NOT NULL DEFAULT 'auto',
        public       boolean NOT NULL DEFAULT false,
        max_size_mb  bigint NOT NULL DEFAULT 0,
        state        text NOT NULL DEFAULT 'attached',
        created_at   timestamptz NOT NULL DEFAULT now()
    )",
    // When each scheduled job of the running spec is due next. Kept as rows so
    // that finding what is due is one small query, not a reading of every spec.
    "CREATE TABLE IF NOT EXISTS job_schedules (
        project_id  uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        job         text NOT NULL,
        schedule    text NOT NULL,
        next_at     timestamptz NOT NULL,
        PRIMARY KEY (project_id, job)
    )",
    "CREATE INDEX IF NOT EXISTS job_schedules_due ON job_schedules (next_at)",
    // The latest restore asked for: counted, so the host carries each out once.
    "ALTER TABLE volumes ADD COLUMN IF NOT EXISTS restore_id bigint NOT NULL DEFAULT 0",
    "ALTER TABLE volumes ADD COLUMN IF NOT EXISTS restore_snapshot_ms bigint",
    // Optional ownership for non-root service volumes (e.g. Loki/Prometheus).
    "ALTER TABLE volumes ADD COLUMN IF NOT EXISTS uid int",
    "ALTER TABLE volumes ADD COLUMN IF NOT EXISTS gid int",
    // Remember the owning organization even after a project is deleted, so detached volumes stay visible and removable.
    "ALTER TABLE volumes ADD COLUMN IF NOT EXISTS org_id uuid REFERENCES organizations(id) ON DELETE CASCADE",
    "UPDATE volumes v SET org_id = p.org_id FROM projects p WHERE v.project_id = p.id AND v.org_id IS NULL",
    // Per-service rolling restart counters so restarting a service replaces only its pods without restarting databases.
    "ALTER TABLE projects ADD COLUMN IF NOT EXISTS service_restarts jsonb NOT NULL DEFAULT '{}'",
    // Secrets the platform generates itself, such as database passwords.
    // Sealed with the project's key like the others, but not listed or settable through the API.
    "CREATE TABLE IF NOT EXISTS internal_secrets (
        project_id  uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        name        text NOT NULL,
        value       text NOT NULL,
        PRIMARY KEY (project_id, name)
    )",
    // How to work out the secret values a pod needs that no user set.
    "ALTER TABLE pods ADD COLUMN IF NOT EXISTS derived jsonb NOT NULL DEFAULT '{}'",
    // Where each resource sits on the project's map. One layout per project,
    // shared by everyone who works on it; it is not part of the spec.
    "CREATE TABLE IF NOT EXISTS layouts (
        project_id  uuid PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
        positions   jsonb NOT NULL,
        updated_at  timestamptz NOT NULL DEFAULT now()
    )",
    // Single values that belong to the installation as a whole.
    "CREATE TABLE IF NOT EXISTS platform (
        key    text PRIMARY KEY,
        value  text NOT NULL
    )",
    // Added with deploys that roll. A pod is `planned` (reserved, not yet sent to
    // its host), `starting` (on the host, not yet used by anyone), `active` (in
    // use) or `draining` (still running, no longer given new connections).
    // `leaving` marks an active pod that the running deploy will replace.
    "ALTER TABLE pods ADD COLUMN IF NOT EXISTS kind text NOT NULL DEFAULT 'service'",
    "UPDATE pods SET kind = 'database' WHERE kind = 'service' AND jsonb_array_length(COALESCE(spec->'volumes', '[]')) > 0",
    "ALTER TABLE pods ADD COLUMN IF NOT EXISTS state text NOT NULL DEFAULT 'active'",
    "ALTER TABLE pods ADD COLUMN IF NOT EXISTS state_at timestamptz NOT NULL DEFAULT now()",
    "ALTER TABLE pods ADD COLUMN IF NOT EXISTS leaving boolean NOT NULL DEFAULT false",
    "ALTER TABLE pods ADD COLUMN IF NOT EXISTS deploy_id bigint",
    // Host role (`compute` or `edge` for decoupled edge nodes) and operator labels (hardware classes).
    "ALTER TABLE hosts ADD COLUMN IF NOT EXISTS role text NOT NULL DEFAULT 'compute'",
    "ALTER TABLE hosts ADD COLUMN IF NOT EXISTS labels jsonb NOT NULL DEFAULT '{}'",
    // The generation a host's agent last said it had applied.
    "ALTER TABLE hosts ADD COLUMN IF NOT EXISTS applied_generation bigint NOT NULL DEFAULT -1",
    // How often the project was moved to another host; part of its pods' ids.
    "ALTER TABLE projects ADD COLUMN IF NOT EXISTS placement int NOT NULL DEFAULT 0",
    // Set when the project's pods need replacing but a deploy was going on.
    "ALTER TABLE projects ADD COLUMN IF NOT EXISTS redeploy boolean NOT NULL DEFAULT false",
    // The edges' routing table has a generation of its own, the same for every
    // host: a new route concerns all hosts, but none of them has to fetch its
    // pods again for it.
    "INSERT INTO platform (key, value) VALUES ('edge_generation', '0') ON CONFLICT (key) DO NOTHING",
    "ALTER TABLE hosts ADD COLUMN IF NOT EXISTS applied_edge bigint NOT NULL DEFAULT -1",
    "CREATE TABLE IF NOT EXISTS deploys (
        id           bigserial PRIMARY KEY,
        project_id   uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        revision     int NOT NULL,
        reason       text NOT NULL,
        state        text NOT NULL DEFAULT 'running',
        phase        text NOT NULL DEFAULT 'databases',
        step         text,
        message      text,
        events       jsonb NOT NULL DEFAULT '[]',
        created_by   text NOT NULL DEFAULT '',
        started_at   timestamptz NOT NULL DEFAULT now(),
        phase_at     timestamptz NOT NULL DEFAULT now(),
        finished_at  timestamptz
    )",
    // Counted per project, for people: 1, 2, 3. The id is shared by all projects
    // and has gaps, because a plan that is only looked at uses one up.
    "ALTER TABLE deploys ADD COLUMN IF NOT EXISTS number int NOT NULL DEFAULT 0",
    // Snapshot of the project before this deploy, so a failed or cancelled deploy restores it cleanly.
    "ALTER TABLE deploys ADD COLUMN IF NOT EXISTS prev_host_id uuid",
    "ALTER TABLE deploys ADD COLUMN IF NOT EXISTS prev_revision int",
    "ALTER TABLE deploys ADD COLUMN IF NOT EXISTS prev_cpu double precision",
    "ALTER TABLE deploys ADD COLUMN IF NOT EXISTS prev_memory_mb bigint",
    "ALTER TABLE deploys ADD COLUMN IF NOT EXISTS prev_volume_mb bigint",
    "ALTER TABLE deploys ADD COLUMN IF NOT EXISTS prev_placement int",
    "ALTER TABLE deploys ADD COLUMN IF NOT EXISTS prev_volume_overrides jsonb",
    // One deploy at a time per project.
    "CREATE UNIQUE INDEX IF NOT EXISTS deploys_one_running ON deploys (project_id) WHERE state = 'running'",
    "CREATE TABLE IF NOT EXISTS job_runs (
        id            bigserial PRIMARY KEY,
        project_id    uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        job           text NOT NULL,
        revision      int NOT NULL,
        deploy_id     bigint,
        pod_id        text NOT NULL,
        host_id       uuid,
        trigger       text NOT NULL,
        state         text NOT NULL DEFAULT 'waiting',
        exit_code     int,
        message       text,
        timeout_secs  bigint NOT NULL,
        created_at    timestamptz NOT NULL DEFAULT now(),
        started_at    timestamptz,
        finished_at   timestamptz
    )",
    // Credentials for image registries, per project. The password is sealed
    // with the project's key.
    "CREATE TABLE IF NOT EXISTS registries (
        project_id  uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        server      text NOT NULL,
        username    text NOT NULL,
        password    text NOT NULL,
        updated_at  timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (project_id, server)
    )",
    // Public hostnames and their certificates. A hostname belongs to one
    // service of one project. `key_sealed` is sealed with the master key.
    "CREATE TABLE IF NOT EXISTS hostnames (
        hostname         text PRIMARY KEY,
        project_id       uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        service          text NOT NULL,
        kind             text NOT NULL,
        state            text NOT NULL DEFAULT 'pending',
        issuer           text,
        cert_pem         text,
        key_sealed       text,
        not_after        timestamptz,
        error            text,
        attempts         int NOT NULL DEFAULT 0,
        next_attempt_at  timestamptz NOT NULL DEFAULT now(),
        created_at       timestamptz NOT NULL DEFAULT now()
    )",
    // Answers to certificate authorities' challenges, served by every edge.
    "CREATE TABLE IF NOT EXISTS acme_challenges (
        token              text PRIMARY KEY,
        key_authorization  text NOT NULL,
        created_at         timestamptz NOT NULL DEFAULT now()
    )",
    // Answers to DNS-01 challenges served by the built-in authoritative DNS responder.
    "CREATE TABLE IF NOT EXISTS acme_dns_challenges (
        label       text NOT NULL,
        txt_value   text NOT NULL,
        created_at  timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (label, txt_value)
    )",
    // What pods used, one row per pod every ten seconds, kept for an hour:
    // enough for a small graph, not a monitoring system.
    "CREATE TABLE IF NOT EXISTS pod_samples (
        pod_id       text NOT NULL,
        project_id   uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        at           timestamptz NOT NULL DEFAULT now(),
        cpu          double precision,
        memory_mb    double precision,
        in_bps       double precision NOT NULL DEFAULT 0,
        out_bps      double precision NOT NULL DEFAULT 0,
        connections  bigint NOT NULL DEFAULT 0
    )",
    "CREATE INDEX IF NOT EXISTS pod_samples_pod_at ON pod_samples (pod_id, at)",
    "CREATE INDEX IF NOT EXISTS pod_samples_at ON pod_samples (at)",
    // People. A person signs in with an email address and a password and may
    // belong to several organizations, with a role in each.
    "CREATE TABLE IF NOT EXISTS users (
        id          uuid PRIMARY KEY,
        email       text NOT NULL UNIQUE,
        name        text NOT NULL,
        password    text NOT NULL,
        created_at  timestamptz NOT NULL DEFAULT now()
    )",
    "CREATE TABLE IF NOT EXISTS memberships (
        user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        org_id      uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
        role        text NOT NULL,
        created_at  timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (user_id, org_id)
    )",
    // A token is a person's session (with `session`), or an API token someone made.
    "ALTER TABLE tokens ADD COLUMN IF NOT EXISTS user_id uuid REFERENCES users(id) ON DELETE CASCADE",
    "ALTER TABLE tokens ADD COLUMN IF NOT EXISTS session boolean NOT NULL DEFAULT false",
    "ALTER TABLE tokens ADD COLUMN IF NOT EXISTS expires_at timestamptz",
    "ALTER TABLE tokens ADD COLUMN IF NOT EXISTS created_by text",
    // A token may be limited to one project: a pipeline that deploys it needs no more.
    "ALTER TABLE tokens ADD COLUMN IF NOT EXISTS project_id uuid REFERENCES projects(id) ON DELETE CASCADE",
    // Links handed to people: an invitation into an organization, or a way to set a new password.
    "CREATE TABLE IF NOT EXISTS links (
        id          uuid PRIMARY KEY,
        hash        text NOT NULL UNIQUE,
        purpose     text NOT NULL,
        org_id      uuid REFERENCES organizations(id) ON DELETE CASCADE,
        role        text,
        user_id     uuid REFERENCES users(id) ON DELETE CASCADE,
        note        text NOT NULL DEFAULT '',
        created_by  text NOT NULL,
        created_at  timestamptz NOT NULL DEFAULT now(),
        expires_at  timestamptz NOT NULL
    )",
    // The organization that runs the installation sees hosts and zones; the others are its customers.
    // Accounts that exist when this column arrives count as confirmed: nobody asked them to.
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS email_verified_at timestamptz DEFAULT now()",
    // Messages waiting to be handed to the mail server, and what became of them.
    "CREATE TABLE IF NOT EXISTS emails (
        id           bigserial PRIMARY KEY,
        to_address   text NOT NULL,
        subject      text NOT NULL,
        body         text NOT NULL,
        state        text NOT NULL DEFAULT 'waiting',
        attempts     int NOT NULL DEFAULT 0,
        last_error   text,
        created_at   timestamptz NOT NULL DEFAULT now(),
        next_try_at  timestamptz NOT NULL DEFAULT now(),
        sent_at      timestamptz
    )",
    "CREATE INDEX IF NOT EXISTS emails_waiting ON emails (next_try_at) WHERE state = 'waiting'",
    "ALTER TABLE organizations ADD COLUMN IF NOT EXISTS operator boolean NOT NULL DEFAULT false",
    // Set while a host is not heard from: its pods are in no address list. Whether a
    // host may take new work (`state`) is a person's decision; this one is an observation.
    "ALTER TABLE hosts ADD COLUMN IF NOT EXISTS down_since timestamptz",
    // What an organization's projects may reserve together; NULL is no limit.
    "ALTER TABLE organizations ADD COLUMN IF NOT EXISTS cpu_quota double precision",
    "ALTER TABLE organizations ADD COLUMN IF NOT EXISTS memory_quota_mb bigint",
    "ALTER TABLE organizations ADD COLUMN IF NOT EXISTS volume_quota_mb bigint",
    "CREATE TABLE IF NOT EXISTS audit_log (
        id          bigserial PRIMARY KEY,
        at          timestamptz NOT NULL DEFAULT now(),
        actor       uuid,
        actor_name  text NOT NULL,
        action      text NOT NULL,
        target      text NOT NULL,
        detail      jsonb NOT NULL DEFAULT '{}'
    )",
    "ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS org_id uuid",
    // ---- billing ----
    // What each project reserved and from when to when. An invoice is these
    // rows multiplied by prices. Written by a trigger on `projects`, so no
    // code path that changes a reservation can forget to record it; it keeps
    // no reference to the project, so the history outlives it. A row with
    // `job` set is one run of a job.
    "CREATE TABLE IF NOT EXISTS usage_periods (
        id          bigserial PRIMARY KEY,
        org_id      uuid NOT NULL,
        project_id  uuid NOT NULL,
        project     text NOT NULL,
        job         text,
        cpu         double precision NOT NULL,
        memory_mb   bigint NOT NULL,
        volume_mb   bigint NOT NULL,
        from_at     timestamptz NOT NULL DEFAULT now(),
        to_at       timestamptz
    )",
    "CREATE INDEX IF NOT EXISTS usage_periods_org ON usage_periods (org_id, from_at)",
    "CREATE OR REPLACE FUNCTION record_reservation() RETURNS trigger AS $$
     BEGIN
       IF TG_OP = 'DELETE' THEN
         UPDATE usage_periods SET to_at = now() WHERE project_id = OLD.id AND job IS NULL AND to_at IS NULL;
         RETURN OLD;
       END IF;
       IF TG_OP = 'UPDATE' AND NEW.cpu = OLD.cpu AND NEW.memory_mb = OLD.memory_mb AND NEW.volume_mb = OLD.volume_mb THEN
         RETURN NEW;
       END IF;
       UPDATE usage_periods SET to_at = now() WHERE project_id = NEW.id AND job IS NULL AND to_at IS NULL;
       IF NEW.cpu > 0 OR NEW.memory_mb > 0 OR NEW.volume_mb > 0 THEN
         INSERT INTO usage_periods (org_id, project_id, project, cpu, memory_mb, volume_mb)
         VALUES (NEW.org_id, NEW.id, NEW.name, NEW.cpu, NEW.memory_mb, NEW.volume_mb);
       END IF;
       RETURN NEW;
     END $$ LANGUAGE plpgsql",
    "DROP TRIGGER IF EXISTS projects_reservation ON projects",
    "CREATE TRIGGER projects_reservation AFTER INSERT OR UPDATE ON projects FOR EACH ROW EXECUTE FUNCTION record_reservation()",
    "DROP TRIGGER IF EXISTS projects_reservation_end ON projects",
    "CREATE TRIGGER projects_reservation_end BEFORE DELETE ON projects FOR EACH ROW EXECUTE FUNCTION record_reservation()",
    // Projects that existed before reservations were recorded start their history now.
    "INSERT INTO usage_periods (org_id, project_id, project, cpu, memory_mb, volume_mb)
     SELECT p.org_id, p.id, p.name, p.cpu, p.memory_mb, p.volume_mb FROM projects p
     WHERE (p.cpu > 0 OR p.memory_mb > 0 OR p.volume_mb > 0)
       AND NOT EXISTS (SELECT 1 FROM usage_periods u WHERE u.project_id = p.id AND u.job IS NULL AND u.to_at IS NULL)",
    // Who the invoices are made out to, whether deploys are held for unpaid ones, and the amount a month should stay under.
    "ALTER TABLE organizations ADD COLUMN IF NOT EXISTS billing jsonb NOT NULL DEFAULT '{}'",
    "ALTER TABLE organizations ADD COLUMN IF NOT EXISTS suspended boolean NOT NULL DEFAULT false",
    // An organization whose last member deleted their account. It keeps its name, invoices and audit log.
    "ALTER TABLE organizations ADD COLUMN IF NOT EXISTS closed_at timestamptz",
    // A person asked for their account to be deleted; it is, once this moment has passed.
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS delete_after timestamptz",
    // A second factor at sign-in: the secret an authenticator app shares, sealed, and the
    // step of time its last accepted code belonged to, so no code works twice.
    // Whether a person wants to be told by email when something goes wrong in their organizations.
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS notices boolean NOT NULL DEFAULT true",
    // When an organization was last told about one thing, so it is not told again at once.
    "CREATE TABLE IF NOT EXISTS notices (
        org_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
        key      text NOT NULL,
        sent_at  timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (org_id, key)
    )",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_secret text",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_enabled_at timestamptz",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_last_step bigint NOT NULL DEFAULT 0",
    // Codes that each let a person in once without their device. Kept as fingerprints.
    "CREATE TABLE IF NOT EXISTS recovery_codes (
        user_id  uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        hash     text NOT NULL,
        PRIMARY KEY (user_id, hash)
    )",
    "ALTER TABLE organizations ADD COLUMN IF NOT EXISTS budget_cents bigint",
    // Money given to an organization in advance and money taken from that for an invoice. The balance is the sum.
    "CREATE TABLE IF NOT EXISTS credits (
        id          bigserial PRIMARY KEY,
        org_id      uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
        cents       bigint NOT NULL,
        note        text NOT NULL DEFAULT '',
        invoice     text,
        created_by  text NOT NULL,
        created_at  timestamptz NOT NULL DEFAULT now()
    )",
    // Invoices are numbered one after another with no number left out, which a
    // sequence cannot promise: the count is a row, raised in the same
    // transaction that writes the invoice.
    "INSERT INTO platform (key, value) VALUES ('invoice_counter', '0') ON CONFLICT (key) DO NOTHING",
    // An invoice is written once and not changed: its lines, the prices behind
    // them and who it is from and to are kept as they were when it was issued.
    "CREATE TABLE IF NOT EXISTS invoices (
        number          text PRIMARY KEY,
        org_id          uuid NOT NULL REFERENCES organizations(id),
        period          text NOT NULL,
        state           text NOT NULL,
        currency        text NOT NULL,
        subtotal_cents  bigint NOT NULL,
        credit_cents    bigint NOT NULL,
        total_cents     bigint NOT NULL,
        content         jsonb NOT NULL,
        issued_at       timestamptz NOT NULL DEFAULT now(),
        settled_at      timestamptz,
        settled_note    text
    )",
    "ALTER TABLE invoices DROP CONSTRAINT IF EXISTS invoices_org_id_period_key",
    "CREATE UNIQUE INDEX IF NOT EXISTS invoices_org_period_active ON invoices (org_id, period) WHERE state <> 'void'",
    "ALTER TABLE invoices ADD COLUMN IF NOT EXISTS vat_cents bigint NOT NULL DEFAULT 0",
    "ALTER TABLE invoices ADD COLUMN IF NOT EXISTS vat_rate double precision NOT NULL DEFAULT 0",
    // Paying by card. The provider knows an organization as a customer; of the card only
    // what may be shown is kept, with the consent to charge it again.
    "ALTER TABLE organizations ADD COLUMN IF NOT EXISTS mollie_customer text",
    "ALTER TABLE organizations ADD COLUMN IF NOT EXISTS card jsonb",
    // Every payment asked of the provider, and what it last said about it.
    "CREATE TABLE IF NOT EXISTS payments (
        id            text PRIMARY KEY,
        org_id        uuid NOT NULL REFERENCES organizations(id),
        purpose       text NOT NULL,
        invoice       text REFERENCES invoices(number),
        amount_cents  bigint NOT NULL,
        status        text NOT NULL,
        checkout      text,
        created_by    text NOT NULL,
        created_at    timestamptz NOT NULL DEFAULT now(),
        updated_at    timestamptz NOT NULL DEFAULT now()
    )",
    // Where an organization's notices go besides email: a Slack channel or any URL.
    // The URL is a credential (whoever has a Slack webhook can post), so it is sealed;
    // its host is kept apart to show which one it is.
    "CREATE TABLE IF NOT EXISTS alert_hooks (
        id           uuid PRIMARY KEY,
        org_id       uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
        kind         text NOT NULL,
        name         text NOT NULL,
        url_sealed   text NOT NULL,
        url_host     text NOT NULL,
        secret_sealed text NOT NULL,
        created_by   text NOT NULL,
        created_at   timestamptz NOT NULL DEFAULT now(),
        last_sent_at timestamptz,
        last_error   text
    )",
    // Notices waiting to be posted to a hook, written in the transaction of what they report.
    "CREATE TABLE IF NOT EXISTS hook_deliveries (
        id           bigserial PRIMARY KEY,
        hook_id      uuid NOT NULL REFERENCES alert_hooks(id) ON DELETE CASCADE,
        payload      jsonb NOT NULL,
        state        text NOT NULL DEFAULT 'waiting',
        attempts     int NOT NULL DEFAULT 0,
        next_try_at  timestamptz NOT NULL DEFAULT now(),
        created_at   timestamptz NOT NULL DEFAULT now(),
        last_error   text
    )",
    "CREATE INDEX IF NOT EXISTS hook_deliveries_due ON hook_deliveries (next_try_at) WHERE state IN ('waiting', 'sending')",
    // Per environment, the most a member may do there: environment name to role, or to
    // 'none'. An environment not named is open to the member's role in the organization.
    "ALTER TABLE memberships ADD COLUMN IF NOT EXISTS environments jsonb NOT NULL DEFAULT '{}'::jsonb",
    // Single sign-on: people whose verified address is in one of these domains may join
    // the organization through a provider, with this role. With `sso_required` its members
    // sign in through a provider only.
    "ALTER TABLE organizations ADD COLUMN IF NOT EXISTS sso_domains text[] NOT NULL DEFAULT '{}'",
    "ALTER TABLE organizations ADD COLUMN IF NOT EXISTS sso_role text NOT NULL DEFAULT 'viewer'",
    "ALTER TABLE organizations ADD COLUMN IF NOT EXISTS sso_required boolean NOT NULL DEFAULT false",
    // Which account at a provider is which person here, by the provider's own subject.
    "CREATE TABLE IF NOT EXISTS user_identities (
        provider    text NOT NULL,
        subject     text NOT NULL,
        user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        email       text NOT NULL,
        created_at  timestamptz NOT NULL DEFAULT now(),
        last_used_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (provider, subject)
    )",
    // A sign-in through a provider between leaving for it and coming back. Works once, for ten minutes.
    "CREATE TABLE IF NOT EXISTS sso_attempts (
        state       text PRIMARY KEY,
        provider    text NOT NULL,
        nonce       text NOT NULL,
        verifier    text NOT NULL,
        created_at  timestamptz NOT NULL DEFAULT now()
    )",
    // How a session was opened: a password, or a provider's name. An organization that
    // requires single sign-on accepts only the latter.
    "ALTER TABLE tokens ADD COLUMN IF NOT EXISTS via text NOT NULL DEFAULT 'password'",
    // An organization's own OpenID Connect provider: its issuer, and the client registered there.
    // The secret is sealed. Who it signs in is limited to the organization's claimed domains.
    "CREATE TABLE IF NOT EXISTS org_oidc (
        org_id         uuid PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
        issuer         text NOT NULL,
        client_id      text NOT NULL,
        secret_sealed  text NOT NULL,
        updated_by     text NOT NULL,
        updated_at     timestamptz NOT NULL DEFAULT now()
    )",
    // A sign-in through an organization's own provider names the organization.
    "ALTER TABLE sso_attempts ADD COLUMN IF NOT EXISTS org_id uuid",
    // Database replica promotion overrides: maps logical volume names (e.g. "main", "main-read-0")
    // to physical volume IDs so promoting a replica requires zero on-disk renames.
    "ALTER TABLE projects ADD COLUMN IF NOT EXISTS volume_overrides jsonb NOT NULL DEFAULT '{}'",
    // GitOps sync sources: one optional Git repo + branch + spec path per project.
    "CREATE TABLE IF NOT EXISTS gitops_sources (
        project_id            uuid PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
        repo_url              text NOT NULL,
        branch                text NOT NULL DEFAULT 'main',
        path                  text NOT NULL DEFAULT 'fyrtal.yaml',
        token_sealed          text,
        webhook_secret_sealed text NOT NULL,
        auto_sync             boolean NOT NULL DEFAULT false,
        poll_interval_secs    int NOT NULL DEFAULT 60,
        last_commit           text,
        last_spec             text,
        sync_status           text NOT NULL DEFAULT 'unknown',
        last_error            text,
        last_checked_at       timestamptz,
        last_synced_at        timestamptz,
        updated_by            text NOT NULL DEFAULT '',
        updated_at            timestamptz NOT NULL DEFAULT now()
    )",
    // Agent tokens (MCP): marked as an agent's, never an owner's, optionally scoped to several named projects.
    "ALTER TABLE tokens ADD COLUMN IF NOT EXISTS agent boolean NOT NULL DEFAULT false",
    "ALTER TABLE tokens ADD COLUMN IF NOT EXISTS project_ids uuid[]",
    // Destructive spec changes requested by an AI agent wait here for a person to approve or reject them.
    "CREATE TABLE IF NOT EXISTS pending_approvals (
        id           uuid PRIMARY KEY,
        org_id       uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
        project_id   uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        project_name text NOT NULL,
        based_on     int NOT NULL,
        spec         text NOT NULL,
        reasons      jsonb NOT NULL,
        plan         jsonb NOT NULL,
        requested_by text NOT NULL,
        token_id     uuid,
        state        text NOT NULL DEFAULT 'pending',
        decided_by   text,
        decided_at   timestamptz,
        deploy_id    int,
        created_at   timestamptz NOT NULL DEFAULT now()
    )",
    "CREATE INDEX IF NOT EXISTS pending_approvals_project ON pending_approvals (project_id, state, created_at DESC)",
    // Serverless Wasm functions (fyrtal-wasm): compute hosts advertise `wasm = true` when
    // the fyrtal-wasm runtime is active; each deployed function shares the host's ::f000:1 address.
    "ALTER TABLE hosts ADD COLUMN IF NOT EXISTS wasm boolean NOT NULL DEFAULT false",
    "CREATE TABLE IF NOT EXISTS functions (
        id              text PRIMARY KEY,
        project_id      uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        host_id         uuid NOT NULL REFERENCES hosts(id),
        name            text NOT NULL,
        revision        int NOT NULL,
        service_address text NOT NULL,
        spec            jsonb NOT NULL,
        derived         jsonb NOT NULL DEFAULT '{}',
        state           text NOT NULL DEFAULT 'active',
        leaving         boolean NOT NULL DEFAULT false,
        deploy_id       bigint,
        status          jsonb,
        status_at       timestamptz,
        created_at      timestamptz NOT NULL DEFAULT now()
    )",
    // A function a deploy is bringing up is `starting`: its host loads it without serving it,
    // and `ready_gen` is the host generation from which a status report speaks about that load.
    "ALTER TABLE functions ADD COLUMN IF NOT EXISTS ready_gen bigint",
    "CREATE INDEX IF NOT EXISTS functions_host_state ON functions (host_id, state)",
    "CREATE INDEX IF NOT EXISTS functions_project_state ON functions (project_id, state)",
];

pub async fn migrate(pool: &PgPool) -> Result<()> {
    migrate_with_extra(pool, &[]).await
}

pub async fn migrate_with_extra(pool: &PgPool, extra: &[&str]) -> Result<()> {
    for statement in SCHEMA.iter().chain(extra) {
        sqlx::query(sqlx::AssertSqlSafe(*statement)).execute(pool).await?;
    }
    Ok(())
}

/// Tokens are random and long, so a plain hash is enough to keep them out of the database.
pub fn hash_token(token: &str) -> String {
    Sha256::digest(token.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Makes sure the default organization exists and, on a fresh installation,
/// installs the bootstrap token as its first owner token.
pub async fn bootstrap(pool: &PgPool, bootstrap_token: Option<&str>) -> Result<()> {
    sqlx::query("INSERT INTO organizations (id, name) VALUES ($1, 'default') ON CONFLICT (name) DO NOTHING")
        .bind(Uuid::new_v4())
        .execute(pool)
        .await?;
    // The organization the installation starts with is the one that runs it.
    sqlx::query("UPDATE organizations SET operator = true WHERE name = 'default' AND NOT operator")
        .execute(pool)
        .await?;
    let Some(token) = bootstrap_token else {
        return Ok(());
    };
    let users: i64 = sqlx::query("SELECT count(*) FROM tokens WHERE kind = 'user'")
        .fetch_one(pool)
        .await?
        .get(0);
    if users > 0 {
        return Ok(());
    }
    sqlx::query(
        "INSERT INTO tokens (id, hash, kind, role, name, org_id)
         SELECT $1, $2, 'user', 'owner', 'bootstrap', id FROM organizations WHERE name = 'default'
         ON CONFLICT (hash) DO NOTHING",
    )
    .bind(Uuid::new_v4())
    .bind(hash_token(token))
    .execute(pool)
    .await?;
    eprintln!("fyrtal-control: installed the bootstrap owner token");
    Ok(())
}

/// Active edge signing key ring: `current` signs new PROXYv2 headers and QUIC
/// envelopes; `previous` (when present after a rotation) remains accepted for
/// verification during the overlap window so zero in-flight connections break.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EdgeKeyRing {
    pub current: String,
    pub previous: Option<String>,
    pub rotated_at: i64,
}

fn now_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Loads the active edge key ring, creating the initial key on first use.
pub async fn edge_keys(pool: &PgPool, master: &fyrtal_seal::Key) -> Result<EdgeKeyRing> {
    let current = edge_key(pool, master).await?;
    let previous = match sqlx::query("SELECT value FROM platform WHERE key = 'edge_key_prev'")
        .fetch_optional(pool)
        .await?
        .map(|r| r.get::<String, _>(0))
    {
        Some(sealed) => Some(String::from_utf8(master.open(&sealed, "edge-key")?)?),
        None => None,
    };
    let rotated_at = match sqlx::query("SELECT value FROM platform WHERE key = 'edge_key_rotated_at'")
        .fetch_optional(pool)
        .await?
        .and_then(|r| r.get::<String, _>(0).parse::<i64>().ok())
    {
        Some(ts) => ts,
        None => {
            let now = now_unix_secs();
            sqlx::query("INSERT INTO platform (key, value) VALUES ('edge_key_rotated_at', $1) ON CONFLICT (key) DO NOTHING")
                .bind(now.to_string())
                .execute(pool)
                .await?;
            now
        }
    };
    Ok(EdgeKeyRing { current, previous, rotated_at })
}

/// Rotates the installation's edge signing key atomically: moves `current` to
/// `previous`, generates a fresh 32-byte key as `current`, records the rotation
/// timestamp, and bumps `edge_generation` so every host picks up both keys.
pub async fn rotate_edge_key(pool: &PgPool, master: &fyrtal_seal::Key) -> Result<EdgeKeyRing> {
    let new_key = fyrtal_seal::Key::generate()?.to_hex();
    let new_sealed = master.seal(new_key.as_bytes(), "edge-key")?;
    let now = now_unix_secs();

    let mut tx = pool.begin().await?;
    let old_sealed: Option<String> = sqlx::query("SELECT value FROM platform WHERE key = 'edge_key' FOR UPDATE")
        .fetch_optional(&mut *tx)
        .await?
        .map(|r| r.get::<String, _>(0));

    let previous = match old_sealed {
        Some(ref sealed) => {
            sqlx::query(
                "INSERT INTO platform (key, value) VALUES ('edge_key_prev', $1)
                 ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
            )
            .bind(sealed)
            .execute(&mut *tx)
            .await?;
            Some(String::from_utf8(master.open(sealed, "edge-key")?)?)
        }
        None => None,
    };

    sqlx::query(
        "INSERT INTO platform (key, value) VALUES ('edge_key', $1)
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
    )
    .bind(&new_sealed)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO platform (key, value) VALUES ('edge_key_rotated_at', $1)
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
    )
    .bind(now.to_string())
    .execute(&mut *tx)
    .await?;

    bump_edge(&mut tx).await?;
    tx.commit().await?;

    Ok(EdgeKeyRing {
        current: new_key,
        previous,
        rotated_at: now,
    })
}

/// The key with which edges sign what they tell pods about a client, as
/// hexadecimal. Made on first use and kept sealed with the master key.
pub async fn edge_key(pool: &PgPool, master: &fyrtal_seal::Key) -> Result<String> {
    if let Some(sealed) = sqlx::query("SELECT value FROM platform WHERE key = 'edge_key'")
        .fetch_optional(pool)
        .await?
        .map(|r| r.get::<String, _>(0))
    {
        return Ok(String::from_utf8(master.open(&sealed, "edge-key")?)?);
    }
    let key = fyrtal_seal::Key::generate()?.to_hex();
    sqlx::query("INSERT INTO platform (key, value) VALUES ('edge_key', $1) ON CONFLICT (key) DO NOTHING")
        .bind(master.seal(key.as_bytes(), "edge-key")?)
        .execute(pool)
        .await?;
    // Re-read in case another control plane instance won the race.
    let sealed: String = sqlx::query("SELECT value FROM platform WHERE key = 'edge_key'")
        .fetch_one(pool)
        .await?
        .get(0);
    Ok(String::from_utf8(master.open(&sealed, "edge-key")?)?)
}

/// The platform CA: it certifies hosts and the control plane's listener for agents.
/// Created on first use; its key is stored sealed with the master key.
pub async fn platform_ca(pool: &PgPool, master: &fyrtal_seal::Key) -> Result<fyrtal_pki::Ca> {
    stored_ca(pool, master, "ca", "platform").await
}

/// A certificate authority that belongs to the installation, kept in the
/// `platform` table under `<prefix>_cert` and `<prefix>_key` and created on
/// first use. The key is sealed with the master key.
pub async fn stored_ca(pool: &PgPool, master: &fyrtal_seal::Key, prefix: &str, label: &str) -> Result<fyrtal_pki::Ca> {
    // The platform CA keeps the context it was first sealed under.
    let context = if prefix == "ca" { "platform-ca".to_string() } else { format!("stored-ca:{prefix}") };
    let (cert_key, key_key) = (format!("{prefix}_cert"), format!("{prefix}_key"));
    let read = || async {
        let rows = sqlx::query("SELECT key, value FROM platform WHERE key = $1 OR key = $2")
            .bind(&cert_key)
            .bind(&key_key)
            .fetch_all(pool)
            .await?;
        let get = |k: &str| rows.iter().find(|r| r.get::<String, _>("key") == k).map(|r| r.get::<String, _>("value"));
        Ok::<_, sqlx::Error>(get(&cert_key).zip(get(&key_key)))
    };
    if read().await?.is_none() {
        let ca = fyrtal_pki::create_ca(label)?;
        let sealed = master.seal(ca.key_pem.as_bytes(), &context)?;
        // Both rows or neither; if another process got there first, its CA wins.
        let mut tx = pool.begin().await?;
        let inserted = sqlx::query("INSERT INTO platform (key, value) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING")
            .bind(&cert_key)
            .bind(&ca.cert_pem)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if inserted == 1 {
            sqlx::query("INSERT INTO platform (key, value) VALUES ($1, $2)")
                .bind(&key_key)
                .bind(sealed)
                .execute(&mut *tx)
                .await?;
            eprintln!("fyrtal-control: created the certificate authority for {label}");
        }
        tx.commit().await?;
    }
    let (cert_pem, sealed) = read().await?.ok_or_else(|| anyhow::anyhow!("the certificate authority {prefix} is incomplete in the database"))?;
    let key_pem = String::from_utf8(master.open(&sealed, &context)?)?;
    Ok(fyrtal_pki::Ca { cert_pem, key_pem })
}

pub async fn audit(
    tx: &mut Transaction<'_, Postgres>,
    actor: Option<Uuid>,
    actor_name: &str,
    action: &str,
    target: &str,
    detail: serde_json::Value,
) -> Result<(), sqlx::Error> {
    // The organization is the acting token's, so each organization reads only its own log.
    sqlx::query(
        "INSERT INTO audit_log (actor, actor_name, action, target, detail, org_id)
         VALUES ($1, $2, $3, $4, $5, (SELECT org_id FROM tokens WHERE id = $1))",
    )
        .bind(actor)
        .bind(actor_name)
        .bind(action)
        .bind(target)
        .bind(detail)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

const HOSTS_WITH_RESERVATIONS: &str = "
    SELECT h.id, h.name, h.zone, h.arch, h.role, h.labels, h.state, h.cpu_threads, h.memory_mb, h.volume_mb,
           COALESCE((
               SELECT sum(v.size_mb) FROM volumes v
               WHERE v.host_id = h.id AND v.project_id IS DISTINCT FROM $2
           ), 0)::bigint AS reserved_volume_mb,
           COALESCE(h.last_seen_at > now() - make_interval(secs => $1), false) AS seen,
           COALESCE((
               SELECT sum((p.spec->'resources'->>'cpu')::double precision) FROM pods p
               WHERE p.host_id = h.id AND p.kind <> 'job'
                 AND p.state IN ('active', 'starting', 'planned')
                 AND p.project_id IS DISTINCT FROM $2
           ), 0)::double precision AS reserved_cpu,
           COALESCE((
               SELECT sum((p.spec->'resources'->>'memory_mb')::bigint) FROM pods p
               WHERE p.host_id = h.id AND p.kind <> 'job'
                 AND p.state IN ('active', 'starting', 'planned')
                 AND p.project_id IS DISTINCT FROM $2
           ), 0)::bigint AS reserved_memory_mb
    FROM hosts h
    ORDER BY h.name";

/// All hosts with what is reserved on them. Reservations of `except_project` are
/// left out, so a project being updated does not compete with its own old size.
pub async fn hosts_with_reservations(
    tx: &mut Transaction<'_, Postgres>,
    except_project: Option<Uuid>,
) -> Result<Vec<HostCap>, sqlx::Error> {
    let rows = sqlx::query(HOSTS_WITH_RESERVATIONS)
        .bind(HOST_SEEN_WITHIN_SECS as f64)
        .bind(except_project)
        .fetch_all(&mut **tx)
        .await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let labels: std::collections::BTreeMap<String, String> = r
                .get::<serde_json::Value, _>("labels")
                .as_object()
                .map(|m| {
                    m.iter()
                        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                        .collect()
                })
                .unwrap_or_default();
            HostCap {
                id: r.get("id"),
                name: r.get("name"),
                zone: r.get("zone"),
                arch: r.get("arch"),
                role: r.get("role"),
                labels,
                state: r.get("state"),
                seen: r.get("seen"),
                cpu_threads: r.get("cpu_threads"),
                memory_mb: r.get("memory_mb"),
                reserved_cpu: r.get("reserved_cpu"),
                reserved_memory_mb: r.get("reserved_memory_mb"),
                volume_mb: r.get("volume_mb"),
                reserved_volume_mb: r.get("reserved_volume_mb"),
            }
        })
        .collect())
}

/// Tells the hosts that run the project's pods that their wanted state
/// changed, and, when the project is reachable from the internet, every edge
/// that its routes may have changed.
pub async fn bump_for_project(tx: &mut Transaction<'_, Postgres>, project: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE hosts SET generation = generation + 1
         WHERE id IN (
             SELECT host_id FROM pods WHERE project_id = $1
             UNION
             SELECT host_id FROM functions WHERE project_id = $1
         )",
    )
    .bind(project)
    .execute(&mut **tx)
    .await?;
    let public = sqlx::query("SELECT 1 FROM hostnames WHERE project_id = $1 LIMIT 1")
        .bind(project)
        .fetch_optional(&mut **tx)
        .await?
        .is_some();
    if public {
        bump_edge(tx).await?;
    }
    Ok(())
}

/// Tells every edge that its routing table changed.
pub async fn bump_edge(tx: &mut Transaction<'_, Postgres>) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE platform SET value = (value::bigint + 1)::text WHERE key = 'edge_generation'")
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// `h.<...>` conditions that are true for a host that reports and has not yet
/// taken in the edges' latest routing table. For use in a query over `hosts h`.
pub const EDGE_BEHIND: &str =
    "h.applied_edge < (SELECT value::bigint FROM platform WHERE key = 'edge_generation')";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_hash_is_sha256_hex() {
        assert_eq!(
            hash_token("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
