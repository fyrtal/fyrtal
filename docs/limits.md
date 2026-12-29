# What Fyrtal does not do

Fyrtal is young. This page lists what is missing or limited, so that you find out here and not in production.

## Your data

- **Snapshots stay on the same host as the database.** For anything that must outlive the machine, give the database a `backup` bucket: encrypted dumps, and with `pointInTime` the write-ahead log, go to any S3 store. See [Databases](databases.md).
- **Recovery is a copy, not a switch-over.** Restoring from the bucket, including to a second in the past, restores a copy beside the database and swaps it in. A large database takes as long as a dump and a restore take, and needs the space twice meanwhile; there is no standby to fail over to.
- **The last minute may be missing.** The log goes to the bucket when a part of it is full, and at least once a minute.
- **Redis is not restored from the bucket.** Its dumps are there, but bringing one back is by hand; Redis is put back from its volume's snapshots.
- **No download of a database dump** from the console. Use `fyrtal db dump` from the CLI, or `fyrtal-dbtool` with the bucket's settings and key to fetch and decrypt an S3 backup.
- **Services with volumes are pinned to one host.** Ordinary services can attach a persistent btrfs volume (`volume: { mount, size }`), which pins them to `replicas: 0` or `1` on the volume's host. Services without a volume lose their container filesystem on restart or deploy.
- **PostgreSQL, Redis and SQLite only.** Other stores can run as plain services, without a volume, which means without keeping their data.

## Availability

- **A lost machine is noticed, not repaired.** When a machine stops answering, its pods are taken out of the routing within about half a minute and you are told which of your services are gone and which still answer. A service with replicas on another machine keeps answering. Nothing is moved or restored by itself: a service with all its pods on that machine, and any database there, is down until the machine is back or someone brings the project up elsewhere.
- **A database is one instance.** There is no standby. Changing a database's settings or version restarts it, which interrupts connections for a moment.
- **No autoscaling.** A service runs the number of replicas the spec says.

## Building and running

- **Images are pulled, never built.** Your pipeline builds and pushes; Fyrtal runs the result.
- **One container per pod, one port per service.** A second process belongs in a second service.
- **Config and secret files are size-bounded.** Services can mount read-only `files` (up to 256 KiB per service) and `secretFiles` from `spec.secrets`, but not arbitrary host paths.
- **Preview environments are CLI-driven.** Ephemeral branch/PR preview projects are created and torn down via `fyrtal preview up` / `fyrtal preview down` (e.g. from CI) rather than automatically by a built-in GitHub App.
- **Jobs may run more than once.** If the machinery restarts in the middle of a run, the job is started again. Write jobs so that a second run does no harm.

## Network

- **Public traffic is HTTPS on port 443,** WebSockets included. There are no other public ports and no plain TCP or UDP from outside.
- **Path routing is prefix-based.** `spec.routes` splits a hostname by longest path prefix across services of the same project; regex rewrites and header-based routing are not built.
- **Pods cannot reach private address ranges.** They reach the internet, and each other only through `uses`.

## Looking in

- **Logs are kept on the host for the console's recent lines.** For long-term retention or search, ship logs to an in-project Loki (with a persistent `volume`) or an external log endpoint (`spec.logs.url`).
- **Basic request counts and latency only.** Public listeners track status-code and duration histograms per service, without storing per-request access logs. Your application's own metrics can be scraped.
- **No choice of which notices you get.** Notices go by email (where the installation sends email) and to any Slack or webhook URL configured under Organization → Alerts, all or none.

## Access

- **SSO is configured per installation.** Google, Microsoft, GitHub (cloud edition) and OIDC (standalone) are supported once configured in `control.env`.
- **An organization cannot require the second step of its members.**

## Paying

- **Cards only, where the installation takes payments at all.** No direct debit.
- **No refunds or corrections through the console.**
