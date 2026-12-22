# Fyrtal — installing and upgrading

Status: 2026-11-27. The scripts in `install/` are checked by `dev/try-install.sh` on Debian 13 machines played by containers: install, restart, upgrade and reboot. They have not yet run on real hardware; the section "Not yet proven" says what that leaves open.

## What you need

| Machine | Runs | Needs |
|---|---|---|
| One for the control plane | `fyrtal-control` and its PostgreSQL | Small: 2 vCPU, 4 GB. A public address if the console is to be reached from outside |
| One or more hosts | `fyrtal-agent`, one `fyrtal-supervisor` per pod, `fyrtal-edge` | A public IPv4 and IPv6 address; an IPv6 /64 **routed** to the machine for pods; an empty disk or partition for volumes |

Debian 12 or newer, Ubuntu 22.04 or newer, or a current Fedora. The scripts use `apt-get` or `dnf` and systemd.

**Keep the control plane off the hosts.** The console and the edge both want ports 80 and 443, and a host that fails should not take the control plane with it. If it has to share a machine, give the console an address of its own and set `FYRTAL_CONSOLE_LISTEN`, `FYRTAL_CONSOLE_HTTP_LISTEN` (control plane) and `FYRTAL_EDGE_LISTEN`, `FYRTAL_EDGE_HTTP_LISTEN` (edge) to different addresses.

### DNS

| Name | Points at | For |
|---|---|---|
| `console.example.com` | the control plane | the console and the API |
| `control.example.com` | the control plane | hosts reaching it on port 7001; may be the same name as the console |
| `edge.example.com` | every host that takes public traffic | customers point their own hostnames here |
| `*.apps.example.com` | the same hosts | the hostname every public service gets by default |

### Ports

| Machine | Port | Open to |
|---|---|---|
| Control plane | 443, 80 | everyone (console; port 80 answers certificate challenges and redirects) |
| Control plane | 7001 | the hosts only |
| Control plane | 7000 | nobody; it listens on the machine itself |
| Host | 443, 80 | everyone |
| Host | everything to and from the pod range | the other hosts |

Everything public comes in through the edge. The scripts do not configure a firewall for the machine itself; do that with your provider's or your own.

## 1. Build a release

On a machine with Docker and this repository:

```
install/package.sh amd64        # or arm64
```

It prints the path of `fyrtal-<version>-linux-<arch>.tar.gz`: the five programs, built static, and the install scripts. Copy it to every machine and unpack it.

## 2. The control plane

```
tar xzf fyrtal-*.tar.gz && cd fyrtal-*/
./control.sh \
  --agent-name control.example.com \
  --console-hostname console.example.com \
  --letsencrypt-staging --acme-contact ops@example.com \
  --apps-domain apps.example.com \
  --edge-hostname edge.example.com
```

It installs PostgreSQL on the machine (or uses `--database-url`), writes `/etc/fyrtal/control.env`, and starts `fyrtal-control` as its own user under systemd. At the end it prints the first owner's token and the enrollment token.

- **Start with `--letsencrypt-staging`.** Its certificates are not trusted by browsers, but its limits are generous. When the console and one service have their certificates, change `FYRTAL_ACME_DIRECTORY` in the settings to `https://acme-v02.api.letsencrypt.org/directory` and restart.
- **Copy `FYRTAL_MASTER_KEY` off the machine now.** It seals every private key in the database. A database backup is unreadable without it, and it must not be kept next to that backup.
- **Running `control.sh` again never changes the settings.** Edit `/etc/fyrtal/control.env` and run `systemctl restart fyrtal-control`.

Sign in to the console with the first owner's token, then create your own account under Organization and stop using the token.

## 3. Each host

Copy `/etc/fyrtal/platform-ca.pem` from the control plane to the host. It is public; it lets the host know it is talking to your control plane.

```
tar xzf fyrtal-*.tar.gz && cd fyrtal-*/
./host.sh \
  --control-url https://control.example.com:7001 \
  --ca-file platform-ca.pem \
  --enroll-token <printed by control.sh> \
  --zone fsn1 \
  --pod-prefix 2001:db8:1:2::/64 \
  --pool-device /dev/sdb \
  --pod-deny 203.0.113.0/24,2001:db8:1::/48
```

- **`--pod-prefix`** must be a range the provider routes to this machine, not merely one the machine sits in. Pods on different hosts reach each other through it.
- **`--pool-device`** is formatted as btrfs and mounted at `/var/lib/fyrtal/volumes`. A device holding any other filesystem is refused and left alone. Use `--pool-dir` for a btrfs filesystem you prepared yourself, or `--no-volumes` for a host without databases.
- **`--pod-deny`** lists what pods must not reach besides private ranges: put the network your hosts and the control plane are in here.
- **`--zone`** is the name customers write in a spec. Hosts in one zone must be able to reach each other's pod ranges.

The script installs podman, nftables and btrfs-progs, starts `fyrtal-agent` and `fyrtal-edge`, and waits until the host has registered. The host then shows in the console under Hosts.

### What runs on a host

| Unit | What it is |
|---|---|
| `fyrtal-agent` | The agent. Stopping or restarting it leaves pods running |
| `fyrtal-edge` | Public traffic. Runs as root with every privilege but binding ports 80 and 443 taken away |
| `fyrtal-pods` | Does nothing while the machine runs. At shutdown it asks every pod to stop and waits up to two minutes, so databases close properly |

Logs: `journalctl -u fyrtal-agent -t fyrtal-agent` (without `-t`, podman's own lines are mixed in), `journalctl -u fyrtal-edge`. A pod's files are in `/var/lib/fyrtal/pods/<pod>/`.

## 4. Check the installation

1. Both hosts are listed under Hosts with their capacity.
2. Deploy a project with a public service and a database; open its hostname.
3. From one host, `ping` a pod's address on the other.
4. `journalctl -u fyrtal-agent -t fyrtal-agent | grep WARNING` prints nothing. A warning about volume size limits means the filesystem cannot hold a volume to its size, and the host must not take customers.
5. Reboot a host. Its pods are back within a minute without anyone doing anything.
6. Run the deploy smoke test against your installation:
   ```
   dev/try-deploy.sh --target https://console.example.com --token <owner-token>
   ```
   Add `--insecure` while still on `--letsencrypt-staging` (or `--zone <zone>` to pick a specific zone). It deploys a throwaway `fyrtal-smoke-*` project, verifies rolling updates, jobs, rollback on failure, and cancellation over the API, then deletes the project on exit (set `KEEP=1` to inspect it). The other `dev/try-*.sh` scenarios still start their own Docker containers.

## Upgrading

Build a new release, unpack it on each machine, and run:

```
./upgrade.sh
```

Control plane first, then the hosts one at a time.

| Program | What an upgrade does to running things |
|---|---|
| Control plane | The API and console are away for a second or two. Pods and public traffic are not affected. A deploy in progress continues afterwards |
| Agent | Nothing. Pods keep running; the new agent picks them up |
| Supervisor | Nothing at once. Each pod keeps the supervisor it started with and gets the new one when it is next replaced, which a deploy does |
| Edge | Zero-downtime reload (`systemctl reload fyrtal-edge` / `SIGUSR2`): the replacement binds `SO_REUSEPORT` TCP/UDP listeners, takes over `MAINPID`, and the old process drains active connections up to `--drain-timeout` (default 60s) |

To move every pod onto a new supervisor, redeploy the projects or drain the host.

## Billing

Billing is off after `control.sh`. To switch it on, add to `/etc/fyrtal/control.env` and restart:

```
FYRTAL_BILLING=true
FYRTAL_SELLER_COUNTRY=BG
FYRTAL_VAT_RATE=20
FYRTAL_NEW_ORG_CREDIT=5
FYRTAL_INVOICE_FROM="Example Cloud EOOD
1 Vitosha Blvd, 1000 Sofia, Bulgaria
VAT number BG000000000"
```

### Paying by card

With an account at Mollie, add its API key and restart:

```
FYRTAL_MOLLIE_KEY=test_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
```

- Start with the test key. No money moves, and the console says that payments are in test mode. Change to the live key when one whole round has worked: add a card, issue an invoice, see it paid.
- Cards have to be switched on for the profile in Mollie's dashboard, and charging a stored card needs Mollie to have enabled recurring payments for the account.
- Mollie sends word of each payment to `https://<console hostname>/v1/billing/mollie`. Nothing has to be set up for that at Mollie; the address travels with each payment. It must be reachable from the internet.
- This has run against a stand-in for Mollie only (`dev/try-payments.sh`). The first round against Mollie itself is still to be done.

## Email

Without a mail server the installation sends nothing: invitations and links for new passwords are handed over by people. To switch email on, add to `/etc/fyrtal/control.env` and restart:

```
FYRTAL_SMTP_URL=smtps://user:password@smtp.example.com
FYRTAL_MAIL_FROM=Example Cloud <hello@example.com>
FYRTAL_SUPPORT_EMAIL=support@example.com
```

- `smtps://` is TLS from the start (port 465), `smtp+tls://` is STARTTLS (port 587), `smtp://` is no encryption and takes no password: for a relay on the same machine. Characters in the user name or password that mean something in a URL are written as `%xx`.
- Links in messages lead to `https://<console hostname>`; set `FYRTAL_CONSOLE_URL` if the console is reached another way.
- From then on a new account has to confirm its address before its organization's first deploy. Accounts that exist already are not asked.
- Set up SPF and DKIM for the sender's domain with your mail provider, or the messages will land in spam.

`journalctl -u fyrtal-control | grep mail` shows a message that could not be sent; the `emails` table in the database holds each one with what the mail server said.

## Signing in through Google, Microsoft or GitHub

Register the console with each provider you want, with the redirect address `<console URL>/v1/auth/sso/<provider>/callback`, and add the client's id and secret to `/etc/fyrtal/control.env`:

```
FYRTAL_SSO_GOOGLE_CLIENT_ID=…apps.googleusercontent.com
FYRTAL_SSO_GOOGLE_CLIENT_SECRET=…
FYRTAL_SSO_MICROSOFT_CLIENT_ID=…
FYRTAL_SSO_MICROSOFT_CLIENT_SECRET=…
FYRTAL_SSO_MICROSOFT_TENANT=<tenant id>      # or `organizations`, see below
FYRTAL_SSO_GITHUB_CLIENT_ID=…
FYRTAL_SSO_GITHUB_CLIENT_SECRET=…
```

- Google: an OAuth client of type "Web application". GitHub: an OAuth app (not a GitHub App). Microsoft: an app registration with a client secret and the redirect address as a "Web" platform.
- With one Microsoft tenant named, its directory vouches for its users' addresses. With `organizations`, any work account may sign in, and an address counts only with the optional claim `xms_edov` added to the ID token in the app registration's token configuration.
- The redirect address uses `https://<console hostname>`, or `FYRTAL_CONSOLE_URL` when that is set.
- Owners then claim their domains and, if they want, require a provider for their members, on the console's Organization → Single sign-on page.

`fyrtal-control --help` describes every setting.

## Not yet proven

- **Real hardware.** Everything above ran on machines played by containers. Routed IPv6 from a provider, volume size limits, and a disk announced by the machine at boot are the three things a container cannot show.
- **Let's Encrypt.** Certificates were issued by a test authority only.
- **Backup.** There is no script to back up or restore the control plane's database. Until there is, use `pg_dump` on a timer and keep the master key elsewhere.
- **A firewall for the machines themselves.** The scripts open and close nothing. The agent's own rules cover pods only.
- **Upgrades across versions.** An upgrade to the same version is rehearsed. Whether an old agent works with a new control plane for the minutes in between has no test, because there has only ever been one version.
