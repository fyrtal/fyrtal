# What Fyrtal does not do

Fyrtal is young. This page lists what is missing or limited, so that you find out here and not in production.

## Your data

- **Snapshots stay on the same host as the database.** For anything that must outlive the machine, give the database a `backup` bucket: encrypted dumps, and with `pointInTime` the write-ahead log, go to any S3 store. See [Databases](databases.md).
- **Recovery is a copy, not a switch-over.** Restoring from the bucket, including to a second in the past, restores a copy beside the database and swaps it in. A large database takes as long as a dump and a restore take, and needs the space twice meanwhile; there is no standby to fail over to.
- **The last minute may be missing.** The log goes to the bucket when a part of it is full, and at least once a minute.
- **Redis is not restored from the bucket.** Its dumps are there, but bringing one back is by hand; Redis is put back from its volume's snapshots.
- **No download of a database dump** from the console. `fyrtal-dbtool` with the bucket's settings and the key fetches and decrypts any backup.
- **Only databases keep files.** A service's disk is emptied on every restart and deploy. There are no volumes for ordinary services and no object storage. Anything a service must keep belongs in a database or in storage outside.
- **PostgreSQL, Redis and SQLite only.** Other stores can run as plain services, without a volume, which means without keeping their data.

## Availability

- **A lost machine is noticed, not repaired.** When a machine stops answering, its pods are taken out of the routing within about half a minute and you are told which of your services are gone and which still answer. A service with replicas on another machine keeps answering. Nothing is moved or restored by itself: a service with all its pods on that machine, and any database there, is down until the machine is back or someone brings the project up elsewhere.
- **A database is one instance.** There is no standby. Changing a database's settings or version restarts it, which interrupts connections for a moment.
- **No autoscaling.** A service runs the number of replicas the spec says.

## Building and running

- **Images are pulled, never built.** Your pipeline builds and pushes; Fyrtal runs the result.
- **One container per pod, one port per service.** A second process belongs in a second service.
- **No files mounted into a container.** Configuration reaches an application as environment variables. A file it needs must be in the image, or written by the application at start from a variable.
- **No preview environments** per branch or pull request.
- **The command line exists for Linux only.** On macOS and Windows, use the console or a pipeline.
- **Jobs may run more than once.** If the machinery restarts in the middle of a run, the job is started again. Write jobs so that a second run does no harm.

## Network

- **Public traffic is HTTPS on port 443,** WebSockets included. There are no other public ports and no plain TCP or UDP from outside.
- **Hostnames are routed whole.** One hostname leads to one service. Sending `/api` to one service and `/` to another needs a hostname each, or a service of yours that does the splitting.
- **Pods cannot reach private address ranges.** They reach the internet, and each other only through `uses`.

## Looking in

- **Logs are kept on the host, for the console to show the latest lines.** There is no search and no long history unless you send them to a Loki of your own, which keeps them only as long as its pod lives.
- **Nothing is known per request.** Fyrtal passes bytes and does not read them, so there are no status codes, paths or response times from the platform. Your application's own metrics can be scraped.
- **No choice of which notices you get.** Notices go by email (where the installation sends email) and to any Slack or webhook URL configured under Organization → Alerts, all or none.

## Access

- **No single sign-on.** People sign in with email and password, with an authenticator app as an optional second step.
- **An organization cannot require the second step of its members.**

## Paying

- **Cards only, where the installation takes payments at all.** No direct debit.
- **No refunds or corrections through the console.**
