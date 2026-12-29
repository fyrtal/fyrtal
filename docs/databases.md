# Databases

A database in the spec is a PostgreSQL, Redis, or SQLite (libSQL) server on a volume of its own:

```yaml
databases:
  main:
    engine: postgres
    version: "17"
    storage: 20Gi
```

## Connecting

A service or job that lists the database in `uses` is started with a complete address:

| Variable | When | Value |
|---|---|---|
| `MAIN_URL` | always, named after the database | `postgres://app:<password>@localhost:<port>/app` |
| `DATABASE_URL` | when it is the only PostgreSQL database the service uses | the same |
| `REDIS_URL` | when it is the only Redis the service uses | `redis://default:<password>@localhost:<port>/0` |

- **Fyrtal makes the password.** It is random, never shown, and given only to the database and to the pods that use it. For PostgreSQL the user and the database are both called `app`.
- **The address is on the service's own `localhost`.** The connection is encrypted on the way to the database without the application doing anything; connect without TLS, as the address says.
- **To have the database on the port your client expects,** name it: `uses: {main: 5432}`.
- **Nothing outside the project reaches the database,** and no service of the project that does not list it.
- **From your own machine,** `fyrtal proxy PROJECT main` makes the database reachable on `127.0.0.1:5432` for `psql`, TablePlus or an IDE. See [Looking at what runs](observing.md).

## Snapshots, and putting data back

- A volume is snapshotted every five minutes. The newest are kept.
- A snapshot is also taken before a database starts in a new version, so a version that damages data can be undone.
- **Putting a database back:** on the Volumes tab, an owner chooses a snapshot and "Put back to this", and confirms by typing the database's name. The database stops, its current data is kept in a snapshot of its own, and it starts again from the chosen one. What was written since that snapshot is no longer there.

**Snapshots are on the same machine as the database.** They protect against a mistake, such as a bad migration, not against losing the machine. For that, back the database up to a bucket.

## Backups in a bucket

Any S3-compatible store will do: AWS S3, Cloudflare R2, Hetzner, Backblaze B2, Scaleway, or your own MinIO or Garage.

```yaml
spec:
  secrets: [R2_KEY, R2_SECRET]
  buckets:
    backups:
      endpoint: https://<account>.r2.cloudflarestorage.com
      bucket: shop-backups
      accessKeySecret: R2_KEY
      secretKeySecret: R2_SECRET
  databases:
    main:
      engine: postgres
      storage: 20Gi
      backup:
        bucket: backups
        schedule: "0 2 * * *"     # the default: every night at 02:00 UTC
        retentionDays: 14         # optional; the newest backup is kept whatever its age
        pointInTime: true         # PostgreSQL: bring it back to any second, not only to a night
```

- **A backup is a dump:** `pg_dump` for PostgreSQL, a snapshot file for Redis. It runs on its schedule and whenever you press "Back up now" (`POST /v1/projects/PROJECT/databases/main/backup`).
- **Everything is encrypted before it leaves the machine,** with a key Fyrtal makes for the database. Whoever can read the bucket without the key reads nothing. An owner can take the key (`GET /v1/projects/PROJECT/databases/main/backup-key`); **keep it somewhere other than the bucket and Fyrtal**, because without it the backups cannot be read.
- **With `pointInTime`,** PostgreSQL hands every finished part of its write-ahead log to the bucket as it goes, at least once a minute, and each backup also takes a base backup. The database can then be brought back to any second since the first backup after you switched it on. Switching it on restarts the database once.
- **An S3 on your own premises** with a certificate from your own authority: put the authority's certificate in a secret and name it as `caSecret` on the bucket. Pods that use the bucket find it at the path in `AWS_CA_BUNDLE`, which AWS's SDKs read.
- Retention removes dumps and base backups older than `retentionDays`, and the parts of the log that no kept base backup needs. Without `retentionDays` nothing is removed.

### Bringing it back

An owner restores from the database's panel, or with `POST /v1/projects/PROJECT/databases/main/restore`:

| Body | Brings back |
|---|---|
| `{}` | the latest dump |
| `{"dump": "20261128T020000Z.pgdump.enc"}` | that dump, as the backup job's log names it |
| `{"time": "2026-11-28T15:13:07Z"}` | the database as it was at that second; needs `pointInTime` |

- **First the database as it is now is dumped** to the bucket, named `…-before-restore`, so a restore can itself be undone.
- **The database becomes exactly what the backup holds.** The backup is restored into a new database beside the live one; if that fails, nothing changed. Then the live one's connections are closed and the two swap names, and what was replaced is dropped (its dump is already in the bucket). Tables made after the backup are gone. Services see their connections closed once and reconnect.
- **It needs room for the database twice** while it runs.
- **To a moment:** the newest base backup before it is started in a PostgreSQL of its own inside the restore job, replays the log up to that second, and its contents are then copied over. The log reaches the bucket at least once a minute, so the last minute before now may not be there yet.
- **Without Fyrtal:** `fyrtal-dbtool` is a single program. Given the bucket's settings and the key as environment variables, `fyrtal-dbtool list`, `wal-fetch` and `restore` work from any machine with PostgreSQL's client programs. Run `fyrtal-dbtool` without arguments for its usage.
- Redis is restored from its volume's snapshots, not from the bucket.

## Copying data in

To move an existing PostgreSQL database in: open the database's panel, choose "Copy data in", and give the address of the other database. A job dumps everything from there and restores it here, with the client programs of your database's own version. Owners and grants are left behind; everything belongs to `app`.

This is for PostgreSQL only.

## Changing a database

- **More CPU, memory or storage:** change the spec. The database restarts on its volume, which interrupts its connections for a moment.
- **A new major version of PostgreSQL** needs the data converted, which Fyrtal does not do. Make a second database with the new version, copy the data in, and switch your services over.
- **Removing a database from the spec** stops it. Its volume is kept, detached. Adding a database of the same name again uses that volume and its data.

## Redis

Redis here keeps its data: every write is appended to a file on the volume, so it survives restarts and can be put back from a snapshot like PostgreSQL.

- **When memory is full, writes are refused.** Three quarters of the pod's memory is Redis's own ceiling, and nothing is thrown away to make room. An application that expects Redis to forget its oldest entries will see errors instead.
- Give it enough memory for everything you keep in it: `resources: {memory: 1Gi}`.

## SQLite

`engine: sqlite` is for an application written against SQLite whose data several pods must now share. A SQLite file cannot be opened safely from more than one machine, so the database is a server: one pod runs libSQL's server with the file on its volume, and your pods reach it over HTTP.

```yaml
databases:
  main:
    engine: sqlite
    storage: 5Gi
services:
  web:
    image: registry.example.com/web:1
    replicas: 3
    uses: [main]
```

- A service that uses it gets `MAIN_URL` and `MAIN_AUTH_TOKEN`, and `SQLITE_URL` and `SQLITE_AUTH_TOKEN` when it is the only SQLite database the service uses. Give both to a libSQL client: `createClient({ url: process.env.SQLITE_URL, authToken: process.env.SQLITE_AUTH_TOKEN })`. A library that opens a file, such as `better-sqlite3`, cannot be used.
- Snapshots, putting one back, encrypted S3 backups and restores, and the console's query window work as for PostgreSQL. `fyrtal db shell`, `fyrtal db dump`, `fyrtal db load`, and `fyrtal db url` all work over an authenticated tunnel without needing local SQLite tools.
- Functions (`spec.functions`) that declare a SQLite database in `uses:` get both `<NAME>_URL` / `<NAME>_AUTH_TOKEN` and the host-managed `fyrtal:data/sqlite` WIT interface over mTLS.
- To bring data in from an existing SQLite file, make a dump with `sqlite3 old.db .dump` (or `wrangler d1 export` from Cloudflare D1) and load it with `fyrtal db load PROJECT main dump.sql`.
- Not built yet: read replicas and point-in-time recovery. A spec that asks for them is refused and says so.
- `version` is a version of libSQL's server, such as `v0.24.33`.

## What a database is not

One server, on one machine, with no standby: losing the machine means restoring from the bucket onto a new one, not switching over. See [What Fyrtal does not do](limits.md).
