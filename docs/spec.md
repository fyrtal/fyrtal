# The spec

A project is described by one YAML file. Applying it is the only way to change what runs.

```yaml
apiVersion: fyrtal/v1alpha1
kind: Application
metadata:
  name: shop
spec:
  zone: fsn1
  secrets: [SESSION_KEY]
  services:
    web:
      image: ghcr.io/acme/shop-web:1.4.2
      port: 8080
      replicas: 2
      public: true
      uses: [api]
    api:
      image: ghcr.io/acme/shop-api:1.4.2
      port: 9000
      uses: [main]
  jobs:
    migrate:
      image: ghcr.io/acme/shop-api:1.4.2
      command: [migrate]
      run: beforeDeploy
      uses: [main]
  databases:
    main:
      engine: postgres
      storage: 20Gi
```

A key that Fyrtal does not know is an error, not something it ignores. A spec that is refused says every problem it has, not only the first.

## Names

The names of projects, services, jobs and databases are 1 to 30 characters of `a-z`, `0-9` and `-`, starting with a letter and not ending with `-`. A project's name may be 40 characters. A service, a job and a database of one project cannot share a name.

## Top level

| Key | Required | Meaning |
|---|---|---|
| `apiVersion` | yes | `fyrtal/v1alpha1` |
| `kind` | yes | `Application` |
| `metadata.name` | yes | The project's name. It must match the project the spec is applied to |
| `spec.zone` | yes | Where the project runs. The console lists your installation's zones |
| `spec.environment` | no | A label that is part of every service's identity. Default `production` |
| `spec.arch` | no | `amd64` or `arm64`, to pin the kind of machine. Without it Fyrtal chooses |
| `spec.secrets` | no | Names of secrets every pod receives as environment variables. See [Secrets](secrets.md) |
| `spec.logs` | no | Log shipping destination: in-project `loki: <service>`, in-project `victoriaLogs: <service>`, or external `url` + optional `format` (`loki`, `victorialogs`, `otlp`, `json`), `tokenSecret`, `tokenHeader`. See [Looking at what runs](observing.md) |
| `spec.routes` | no | Path-based public routing: `hostname -> { "/prefix": service }`. Longest path prefix wins; dispatched over project mTLS |
| `spec.services` | no | Long-running programs |
| `spec.jobs` | no | Programs that run to the end |
| `spec.databases` | no | PostgreSQL, Redis, and SQLite (libSQL) with a volume |
| `spec.buckets` | no | S3-compatible object storage buckets (platform-managed or 3rd-party: AWS S3, Cloudflare R2, Hetzner Object Storage, B2, Scaleway, MinIO) |

## Services

| Key | Default | Meaning |
|---|---|---|
| `image` | required | The image to run, with its tag. Use a tag that changes with every build |
| `command` | the image's own | Words that replace the image's command. If the image has an entrypoint, they are passed to it as arguments |
| `port` | none | The one port the application listens on. Without it nothing can connect to the service |
| `protocol` | `http` | Upstream protocol on `port`: `http` (HTTP/1.1), `h2c`, or `grpc`. Public TLS always offers HTTP/2 and HTTP/1.1 |
| `replicas` | 1 | How many pods run. Multi-replica services automatically spread across hosts in the zone |
| `placement` | `spread` | Multi-host placement intent: `spread` (soft spread), `strict-spread` (hard anti-affinity), or `near-db` (prefer database host) |
| `class` | none | Optional operator-defined hardware class (e.g. `gpu-l4`, `high-mem`) |
| `resources` | see below | What each pod reserves |
| `public` | false | Gives the service a hostname under the installation's domain. Needs `port` |
| `host` | none | A hostname of your own for the service. Needs `port`. See [Hostnames](hostnames.md) |
| `health` | see below | How Fyrtal decides whether a pod can take traffic |
| `uses` | none | The services and databases this one connects to |
| `env` | none | Plain environment variables. Values are text: write `"8080"` and `"true"` in quotes |
| `volume` | none | Persistent volume on this service: `{ mount, size, uid?, gid? }`. Requires `replicas: 1` |
| `files` | none | Read-only config files mounted into the container (`path -> content`, up to 256 KiB per service) |
| `secretFiles` | none | Secrets from `spec.secrets` mounted as read-only files (`path -> secret_name`) |
| `metrics` | none | Where the application serves Prometheus metrics: `path`, and `port` if it is not the service's own |
| `scrapes` | false | Lets the service read the metrics of every pod in the project |

### uses

A service reaches what it uses on a port of its own `localhost`. Fyrtal carries the connection to the other pod, encrypted, and makes sure both ends are who they claim to be. Nothing else can connect to a service: not another project, and not a service of the same project that does not list it.

```yaml
uses: [api, main]        # ports are given out: api on 10000, main on 10001
```

```yaml
uses:                    # or name the port your application expects
  api: 9000
  main: 5432
```

For every entry the service is started with two variables, named after the entry in capitals with `-` written as `_`:

| Variable | For a service | For a database |
|---|---|---|
| `<NAME>_ADDR` | `localhost:10000` | `localhost:5432` |
| `<NAME>_URL` | `http://localhost:10000` | a complete address with user and password |

A service that uses exactly one PostgreSQL database also gets `DATABASE_URL`, and one that uses exactly one Redis gets `REDIS_URL`. A variable you set yourself in `env` is left as you set it.

A service that is used must have a `port`. Services start after the services they use.

### resources

```yaml
resources:
  cpu: 0.5          # vCPU reserved for the pod. Reserved is what you pay for
  memory: 512Mi     # reserved, and also the limit: a pod that uses more is stopped
  cpuLimit: 2       # optional: how far the pod may go above its reservation when the host has room
```

The smallest reservation is `0.1` vCPU and `128Mi`, which is also the default for services and jobs. A database defaults to `0.5` vCPU and `512Mi`. Memory is written as `512Mi` or `2Gi`.

### health

```yaml
health:
  path: /healthz              # an HTTP path on the service's port; an answer below 400 is healthy
  # or
  command: [/app, healthcheck]  # run inside the container; exit code 0 is healthy
  intervalSeconds: 10
  timeoutSeconds: 5
  retries: 3
  startPeriodSeconds: 0
```

Without `health`, a pod with a port is healthy once the port accepts a connection, and a pod without a port is healthy while its process runs.

Health decides two things. A deploy sends traffic to new pods only once they are healthy. And a pod that was healthy and has been unhealthy for a minute is restarted; one that has never been healthy is given ten minutes.

## Jobs

| Key | Default | Meaning |
|---|---|---|
| `image` | required | As for a service |
| `command` | the image's own | As for a service |
| `run` | `manual` | `manual`: when you start it. `beforeDeploy`: before every deploy; if it fails, nothing is replaced. `schedule`: at the times `schedule` names |
| `schedule` | none | For `run: schedule`: five cron fields in UTC, such as `"0 3 * * *"` for every night at three. Numbers, `*`, ranges, lists and steps; no names and no `@daily` |
| `timeoutSeconds` | 900 | How long a run may take before it counts as failed |
| `resources`, `uses`, `env`, `files`, `secretFiles` | | As for a service |

Any job can also be started by hand, from its panel in the console.

- A scheduled job is not started while its previous run is still going; that occurrence is left out.
- Time that was missed is not made up for.
- A job may run more than once if something restarts in the middle of it. Write it so that this does no harm.

## Databases

| Key | Default | Meaning |
|---|---|---|
| `engine` | required | `postgres`, `redis` or `sqlite` |
| `version` | `17` for PostgreSQL, `7` for Redis, `v0.24.33` for SQLite | The engine's major version. For SQLite it is a version of libSQL's server, which serves the file |
| `storage` | required | The size of the volume, such as `20Gi`. Raising it later is a change to the spec; lowering it is not something to rely on |
| `resources` | `0.5` vCPU, `512Mi` | As for a service |
| `backup` | none | Automated off-host S3 backups to any bucket in `spec.buckets`: `{ bucket, schedule?, prefix?, retentionDays? }` (default schedule `"0 2 * * *"` UTC) |

See [Databases](databases.md) for what they do and what they do not.

## Buckets

An S3-compatible bucket can be **3rd-party** (AWS S3, Cloudflare R2, Hetzner Object Storage, Backblaze B2, Scaleway, MinIO) or **platform-managed** (when `endpoint` is omitted and the installation has `--s3-endpoint` configured).

```yaml
spec:
  secrets: [R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY]
  buckets:
    backups:
      endpoint: https://<account>.r2.cloudflarestorage.com
      bucket: my-prod-backups
      region: auto
      prefix: shop/
      accessKeySecret: R2_ACCESS_KEY_ID
      secretKeySecret: R2_SECRET_ACCESS_KEY
      forcePathStyle: true
  databases:
    main:
      engine: postgres
      storage: 20Gi
      backup:
        bucket: backups
        schedule: "0 2 * * *"
  services:
    api:
      image: ghcr.io/acme/shop-api:1.4.2
      port: 9000
      uses: [main, backups]
```

| Key | Default | Meaning |
|---|---|---|
| `endpoint` | none | `https://` S3 endpoint URL for a 3rd-party S3 provider. Omit for a platform-managed bucket |
| `bucket` | none | External S3 bucket name (required when `endpoint` is set) |
| `region` | `auto` | S3 region name (e.g. `eu-central-1`, `fsn1`, `auto`) |
| `prefix` | none | Optional object key prefix inside the bucket |
| `accessKeySecret` | none | Name of a secret in `spec.secrets` holding the access key ID (required when `endpoint` is set) |
| `secretKeySecret` | none | Name of a secret in `spec.secrets` holding the secret access key (required when `endpoint` is set) |
| `forcePathStyle` | false | Use path-style URLs (`endpoint/bucket/key`) instead of virtual-hosted style |
| `public` | false | Platform-managed buckets only: serve objects publicly read-only |
| `maxSize` | none | Platform-managed buckets only: storage quota, e.g. `50Gi` |
| `retentionDays` | none | Optional object retention in days |
| `corsOrigins` | none | Platform-managed buckets only: allowed browser origins for presigned uploads |

When a service or job lists a bucket in `uses`, Fyrtal injects `<NAME>_ENDPOINT`, `<NAME>_BUCKET`, `<NAME>_REGION`, `<NAME>_ACCESS_KEY_ID`, and `<NAME>_SECRET_ACCESS_KEY`. When a service uses exactly one bucket, it also receives standard AWS SDK defaults (`AWS_ENDPOINT_URL_S3`, `S3_BUCKET`, `AWS_REGION`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`). Databases with `backup:` automatically run scheduled off-host backups (`backup-<db>`) and can be backed up on demand via `POST /v1/projects/<name>/databases/<db>/backup`.

## Placeholders

The command line and the GitHub Action replace `${NAME}` in a spec before applying it, so that a pipeline can name the image it has just built:

```yaml
image: ghcr.io/acme/shop-web:${GITHUB_SHA}
```

A value comes from `--set NAME=VALUE` or from the environment. A placeholder without a value is an error, never an empty text. Write `$${` for a literal `${`. The console does not fill placeholders in.
