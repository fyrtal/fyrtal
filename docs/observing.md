# Looking at what runs

## In the console

The project's page is a map: every service, job and database, the connections between them, and the hostnames that lead in. Selecting something opens its panel.

| What | Where |
|---|---|
| **State of each pod:** starting, running, unhealthy, why it ended | on the map and in the panel |
| **vCPU and memory in use,** against what the pod reserved, over the last hour | the pod's panel |
| **Traffic** along each connection: how much flows, open connections, failures | the connection's panel |
| **Requests from the public:** per second, share answered with 5xx, how long the slowest 5% took | the panel of a hostname's connection |
| **Logs:** the last 200 lines of a pod, kept up to date | the Logs tab of the panel |
| **A terminal** in a running pod, for owners | the Terminal tab |
| **Every deploy** with its steps, times and outcome | the Deploys tab |
| **Runs of a job,** each with its log | the job's panel |

A pod that was stopped for using more memory than it reserved says so in words. A pod that is held back at its CPU ceiling shows a warning.

From a terminal, `fyrtal status PROJECT` and `fyrtal logs PROJECT SERVICE` give the same in text.

A failed deploy, a failed job, a service that keeps stopping, a service whose public answers are 5% or more errors, a machine under your pods that stopped answering and a certificate that cannot be renewed are also reported: by email where the installation sends it, and to Slack or any webhook an owner adds under Organization → Alerts. See [People and access](account.md).

## Metrics for your own Prometheus

`GET /v1/projects/PROJECT/metrics` serves the platform's own numbers for every running pod in the Prometheus text format: no exporter and nothing in the image.

| Metric | What |
|---|---|
| `fyrtal_http_requests_total{code="2xx"…}` | public requests answered, by status class |
| `fyrtal_http_request_duration_seconds` | histogram of the time to the answer's head |
| `fyrtal_connections_open`, `fyrtal_connections_total`, `fyrtal_connections_failed_total` | by `direction` (`inbound`, `public`, `uses`) and `peer` |
| `fyrtal_bytes_received_total`, `fyrtal_bytes_sent_total` | bytes delivered to and sent by the application |
| `fyrtal_pod_cpu_cores`, `fyrtal_pod_memory_bytes`, `fyrtal_pod_restarts_total`, `fyrtal_pod_healthy` | what the kernel accounts to each container |

Scrape it with a viewer's token limited to the project:

```yaml
scrape_configs:
  - job_name: fyrtal-shop
    scheme: https
    metrics_path: /v1/projects/shop/metrics
    authorization: { credentials: fyp_… }
    static_configs: [{ targets: [console.example.com] }]
```

`histogram_quantile(0.95, sum by (le, service) (rate(fyrtal_http_request_duration_seconds_bucket[5m])))` is the p95 per service. Counters start again from zero when a pod is replaced; `rate()` takes care of that.

## Reaching a database or service from your machine

`fyrtal proxy PROJECT NAME` makes a service, a database or one pod reachable on your own machine, the way `kubectl port-forward` does:

```sh
fyrtal proxy shop main                 # Forwarding 127.0.0.1:5432 to main …
psql "postgres://app:…@127.0.0.1:5432/app"
fyrtal proxy shop api --local 9000     # the service's port, on local port 9000
fyrtal proxy shop api --port 9229      # another port of the pod, for a debugger
```

Each connection goes through the control plane and the host's agent to the pod's port; nothing new listens anywhere but on your machine, and only on `127.0.0.1` unless `--address` says otherwise. It needs a developer's role in the project's environment, and every connection is in the audit log.

Fyrtal keeps the latest log lines on the machine that runs the pod, and a short history of usage. It is not a place to search logs from last week. For that, send them on.

## Logs to your own Loki

Name a service of the project that takes logs the way Grafana Loki does, and the lines of every pod are sent to it:

```yaml
spec:
  logs:
    loki: loki
  services:
    loki:
      image: grafana/loki:3.2.1
      port: 3100
      health: {path: /ready, startPeriodSeconds: 60}
      resources: {cpu: 0.3, memory: 512Mi}
    grafana:
      image: grafana/grafana:11.3.0
      port: 3000
      public: true
      uses: {loki: 3100}
```

- Every line carries the labels `project`, `environment`, `service`, `pod` and `stream`. The stream is `stdout` or `stderr` for your application, and `mesh`, `runtime` or `supervisor` for what the platform says about the pod. In Grafana, `{service="web", stream="stderr"}` finds a service's errors.
- There is no address and no token to configure. Only the pods of your project can send.
- Switching it on or off restarts nothing.
- While Loki is away, lines wait and are sent when it is back.
- Grafana reaches Loki at `http://localhost:3100`, because it `uses` it.

**Loki here keeps logs only as long as its pod lives,** unless you attach a `volume` to it or configure Loki to store its data in object storage outside the platform. Grafana's own settings are lost the same way; set what you can through its environment variables.

## Logs to your own VictoriaLogs

Name a service of the project that runs [VictoriaLogs](https://docs.victoriametrics.com/victorialogs/), and the lines of every pod are streamed to its `/insert/jsonline` endpoint over the project mesh:

```yaml
spec:
  logs:
    victoriaLogs: vlogs
  services:
    vlogs:
      image: docker.io/victoriametrics/victoria-logs:v1.15.0
      port: 9428
      public: true
      volume:
        mount: /victoria-logs-data
        size: 10Gi
      resources:
        cpu: 0.25
        memory: 256Mi
```

- Every line is sent as a JSON object with `_time`, `_msg`, and stream fields `project`, `environment`, `service`, `pod`, and `stream` (set via `VL-Stream-Fields` and `_stream_fields`).
- VictoriaLogs includes a built-in web UI at `/select/vmui`, so you can query logs without deploying Grafana.
- Switching it on or off restarts nothing, and lines buffer on disk while the service is away.
- To ship to an external VictoriaLogs instance instead, use `spec.logs.url` (pointing at `/insert/jsonline`) with `format: victorialogs` and an optional `tokenSecret`.

## External log sinks

To ship every pod's logs to a hosted or external collector (Grafana Cloud, Axiom, Better Stack, VictoriaLogs Cloud, an OTLP collector, or a webhook) instead of running one inside the project, configure `spec.logs.url`:

```yaml
spec:
  secrets: [LOG_INGEST_TOKEN]
  logs:
    url: https://logs.example.com/insert/jsonline
    format: victorialogs         # loki (default), victorialogs, otlp, or json
    tokenSecret: LOG_INGEST_TOKEN
    tokenHeader: Authorization   # optional; defaults to Authorization: Bearer <token>
```

- `url` must point to a public endpoint (private, loopback, link-local, and host-local addresses are refused, and HTTP redirects are not followed).
- `loki` sends Loki's push JSON (`streams`), `victorialogs` sends newline-delimited JSON with `VL-Stream-Fields`, `otlp` sends OTLP/HTTP JSON (`resourceLogs`), and `json` sends `{"labels": {...}, "entries": [...]}`.
- Like in-project sinks, lines buffer on disk when the endpoint is unreachable and resume from the saved offset.

## Metrics for Prometheus

If your application serves metrics in the Prometheus format, a collector in the project can scrape every pod:

```yaml
services:
  web:
    image: ghcr.io/acme/web:1.0
    port: 8080
    metrics:
      path: /metrics
      port: 9090          # only if it is not the service's own port
  collector:
    image: grafana/alloy:v1.5.0
    scrapes: true
```

The collector finds everything on its own `localhost`, at the address in `FYRTAL_SCRAPE_URL` (`http://localhost:9900`):

- `/targets` lists the pods that serve metrics, in the form Prometheus reads for HTTP service discovery. A new replica appears by itself.
- `/pods/<pod>/metrics` is one pod's metrics, read at that moment.

For Prometheus, that is:

```yaml
scrape_configs:
  - job_name: fyrtal
    http_sd_configs:
      - url: http://localhost:9900/targets
```

Each pod is a target of its own, with `service` and `pod` as labels. Only a service with `scrapes: true` can read metrics; another service of the same project cannot.

A Prometheus outside the platform cannot reach in. Run a small collector inside that forwards, such as Grafana Alloy or Prometheus in agent mode with `remote_write`. A full Prometheus inside the project loses its data when its pod restarts.
