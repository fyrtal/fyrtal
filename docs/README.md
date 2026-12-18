# Using Fyrtal

These pages are for people who run their applications on a Fyrtal installation. Installing and operating one is in [INSTALL.md](../INSTALL.md); how it works inside is in [ARCHITECTURE.md](../ARCHITECTURE.md).

| Page | What it answers |
|---|---|
| [Quickstart](quickstart.md) | From an image to a running service with a hostname, in ten minutes |
| [The spec](spec.md) | Every key you can write, with its default and its limits |
| [Deploying](deploying.md) | What a deploy does, the command line, and pipelines for GitHub Actions |
| [Databases](databases.md) | PostgreSQL and Redis: connecting, snapshots, putting data back, copying data in |
| [Secrets](secrets.md) | Setting them, what happens when one changes, registry credentials |
| [Hostnames](hostnames.md) | The hostname you get, bringing your own, certificates |
| [Looking at what runs](observing.md) | Logs, usage, a terminal, Prometheus metrics, logs to your own Loki or VictoriaLogs |
| [Moving in](moving-in.md) | Translating Compose, Heroku, Fly and Kubernetes configuration |
| [People and access](account.md) | Roles, invitations, API tokens, a second factor, deleting an account |
| [Billing](billing.md) | What you pay for, invoices, cards |
| [What Fyrtal does not do](limits.md) | Read this before you rely on it |

Three ideas explain most of the rest:

1. **The spec is the only way to change what runs.** One YAML file describes a project. You change the file and apply it; nothing is edited in place.
2. **A plan comes first.** Before anything changes, Fyrtal says what would be created, replaced and removed, and what it will cost.
3. **Services reach each other on `localhost`.** A service lists what it uses, and each of those appears on a port of its own `localhost`. Fyrtal encrypts the connection and checks both ends. There is no service discovery to configure.
