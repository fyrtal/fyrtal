# Fyrtal

A cloud for small applications that you run on your own servers. You describe an application in one file — its services, databases, jobs and hostnames — and Fyrtal runs it on a few Linux machines, with a console, a command line and an API.

It is written in Rust and does not use Kubernetes.

![Fyrtal Console showing a live project architecture map alongside its YAML spec](docs/assets/console-map.png)

> **Status: early.** Everything here is exercised by end-to-end scenarios on machines played by containers. It has not yet run on real hardware or served real customers. `INSTALL.md` lists what is not yet proven.

## What it does

- **One spec per project.** The spec is the only way to change what runs. A deploy shows a plan first, replaces pods one at a time, and goes back if the new version does not become healthy.
- **Post-quantum mutual TLS between services, without code changes.** Every project has its own ECDSA P-384 certificate authority, and all internal traffic (pod-to-pod mesh and agent-to-control-plane) requires TLS 1.3 with post-quantum key exchange (`X25519MLKEM768` / `ML-KEM-1024`) and 256-bit ciphers, with zero classical-only key-exchange fallback. A service can only be reached by the services of its project that the spec names.
- **Databases with volumes.** PostgreSQL, Redis, and SQLite (libSQL) run as part of the project, on btrfs volumes with snapshots and encrypted S3 backups.
- **Public traffic.** Services get a hostname by default and can have their own, with certificates from Let's Encrypt and post-quantum-first TLS (`X25519MLKEM768` / `SECP256R1MLKEM768` with classical fallback) over HTTP/1.1, HTTP/2, and HTTP/3 (QUIC).
- **Secrets, scheduled jobs, logs, metrics and a terminal** in the console and the command line.
- **Log shipping.** Send every pod's lines over the mesh to an in-project Loki or VictoriaLogs service, or ship to any external HTTPS log sink (`loki`, `victorialogs`, `otlp`, or `json`).
- **Prometheus metrics on request.** A service says where its metrics are, a collector in the project is allowed to scrape, and each pod becomes a target reached over mutual TLS.
- **Organizations, roles and API tokens.** Billing, support tickets and email are built in and switched off until you configure them.
- **Coming from elsewhere.** A `docker-compose.yml`, a Heroku `Procfile`, a `fly.toml` or Kubernetes manifests are translated into a first spec, with notes on what did not carry over.
- **Images are pulled, never built.** Your pipeline builds and pushes an image; `action/` is a GitHub Action that then deploys it.

A spec looks like this:

```yaml
apiVersion: fyrtal/v1alpha1
kind: Application
metadata:
  name: blog
spec:
  zone: fsn1
  services:
    web:
      image: ghcr.io/example/blog-web:1.4.2
      port: 8080
      replicas: 2
      public: true
      uses: [render]
    render:
      image: ghcr.io/example/blog-render:1.4.2
      port: 9000
```

## Try it on your machine

You need Docker. A Rust toolchain is not required: the programs are built inside a container.

```
dev/demo.sh
```

This starts a control plane, two hosts and a demo project in containers, and prints the address of the console (http://localhost:17000). `dev/demo.sh stop` removes all of it.

## Use it

`docs/` is the guide for people who run applications on an installation: a quickstart, the spec reference, deploying from a pipeline, databases, secrets, hostnames, and a plain list of what Fyrtal does not do.

## Install it on servers

`INSTALL.md` describes the machines, DNS and ports you need, and the three scripts in `install/` that set up the control plane and each host under systemd.

## How it is built

| Program | What it is |
|---|---|
| `fyrtal-control` | The control plane: API, console, scheduling. Stores everything in PostgreSQL |
| `fyrtal-agent` | One per host. Keeps the host's pods matching what the control plane wants |
| `fyrtal-supervisor` | One per pod. Runs the container, its network, logs and health checks |
| `fyrtal-edge` | One per host. Routes public TLS connections to pods without decrypting them |
| `fyrtal` | The command line |

`ARCHITECTURE.md` explains the design and the reasons for it. `UI.md` describes the console, `BILLING.md` the billing model, and `MCP.md` the built-in MCP server for AI agents.

## Working on it

```
cargo test --workspace                                 # unit tests
node --test crates/fyrtal-core/ui/tests/               # console tests
dev/try-deploy.sh                                      # one end-to-end scenario
```

Each `dev/try-*.sh` starts its own installation in Docker, checks one area and removes it again. The tokens and keys in `dev/lib.sh` are for these throwaway installations only.

## Licence

Fyrtal is licensed under the GNU Affero General Public License, version 3 (`LICENSE`). The command line (`crates/fyrtal-cli`) and the spec format (`crates/fyrtal-spec`) are licensed under Apache 2.0, so that they can be used in other tools without conditions; each of those directories has its own `LICENSE`. The terminal in the console is xterm.js, under the MIT licence (`crates/fyrtal-core/ui/vendor/LICENSE`).
