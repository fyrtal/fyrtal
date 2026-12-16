# Fyrtal — architecture

Status: draft, decisions as of 2026-11-25.

## Three rules

1. **Every connection is post-quantum mutual TLS.** There is no trusted network. All internal channels (pod-to-pod mesh and agent-to-control-plane) enforce TLS 1.3 with post-quantum key exchange (`X25519MLKEM768` / `ML-KEM-1024`, zero classical-only fallback) and 256-bit ciphers (`AES-256-GCM-SHA384` and `CHACHA20-POLY1305`). The only exception is the public listener, which is ordinary TLS — post-quantum-first (`X25519MLKEM768` / `SECP256R1MLKEM768`) with classical fallback — because browsers have no client certificate.
2. **Every project has its own CA.** A certificate from another project fails chain validation, so cross-project isolation is cryptographic and needs no access rules.
3. **Services and pods, without the overhead.** No Kubernetes, no overlay network, no cluster IPs, no network policies, no service mesh sidecars.

Two placement rules follow from these:

- **No network emulation.** Pods have real, routed addresses. Identity decides who may talk to whom; network position decides nothing.
- **A project lives on one machine.** The scheduler places all pods and volumes of a project on the same host. This is a scheduling policy, not an architectural limit: because all addressing goes through identity and mTLS, a project can later span hosts.

## Components

| Component | Runs on | Role |
|---|---|---|
| **Control plane** | its own machine, separate from the hosts | API and UI, spec store and revisions, scheduler, task queue, project CAs, secrets, ACME, failure handling |
| **Agent** | every host | pulls tasks, starts and stops pods through supervisors, manages volumes and snapshots, reports state |
| **Supervisor** | one per pod, on the host side | creates the pod's network namespace, starts the container, terminates TLS in both directions, captures logs, runs health checks |
| **Wasm runtime (`fyrtal-wasm`)** | one per compute host with `--wasm` | pulls and AOT-compiles WASI 0.2 / Spin OCI components, runs scale-to-zero HTTP functions per request under memory/epoch/concurrency caps, terminates public TLS (`:8443`) and per-project mTLS (`:7443`), enforces deny-by-default egress and Postgres/Redis WIT bindings |
| **Edge** | every host for now, on public IPv4 and IPv6 addresses | routes TLS connections to pods and functions by SNI without decrypting them; answers certificate challenges on port 80 |

Everything is written in Rust. The control plane stores its state in PostgreSQL.

The supervisor sits outside the pod, on the host side of its network interface. This is deliberate: it works identically for a container and for a microVM, so the runtime can change without touching networking or identity.

## Object model

| Object | Meaning |
|---|---|
| **Zone** | a location; a set of hosts that fail over to each other |
| **Host** | a physical server in a zone, with an architecture and a capacity |
| **Organization** | owns projects, members and the billing account |
| **Project** | isolation unit; owns a CA, an encryption key, and all resources below |
| **Environment** | `production`, `preview-…`; part of every service identity |
| **Service** | a group of identical pods with a rollout strategy |
| **Function** | a scale-to-zero WASI 0.2 / Spin WebAssembly HTTP workload triggered by HTTPS, project mTLS, cron, or manual invoke; reserves zero CPU/memory while idle |
| **Pod** | one running instance; the model holds a `containers` list, the MVP allows exactly one |
| **Job** | a pod that runs to completion: one-off, before a deploy, or on a schedule |
| **Volume** | local disk attached to a pod; pins the pod to its host |
| **Database** | a template, not a special resource: our PostgreSQL image, a volume and a snapshot schedule |
| **Secret** | encrypted value delivered to pods as an environment variable |
| **Domain** | public hostname routed to a service |

Example spec for a typical small backend: an HTTP service, a background worker, a migration that runs before each deploy, and a database.

```yaml
apiVersion: fyrtal/v1alpha1
kind: Application
metadata:
  name: acme-shop
spec:
  environment: production
  zone: eu-de-1

  services:
    api:
      image: ghcr.io/acme/shop:v42
      command: [serve]
      port: 8080
      replicas: 2
      resources:
        cpu: 0.5
        memory: 512Mi
      host: api.example.com
      health:
        path: /healthz
      uses: [main]
    worker:
      image: ghcr.io/acme/shop:v42
      command: [worker]
      uses: [main]

  jobs:
    migrate:
      image: ghcr.io/acme/shop:v42
      command: [migrate, up]
      run: beforeDeploy
      uses: [main]

  databases:
    main:
      engine: postgres
      storage: 20Gi

  secrets: [SESSION_KEY, PAYMENT_API_KEY]
```

Image tags are resolved to digests when the plan is built, so a rollback returns exactly the same image.

Each pod reserves CPU and memory, as in Kubernetes. The reservation is what the scheduler packs onto hosts and what the customer is billed for; see `BILLING.md`. The interface, teams and the audit log are described in `UI.md`.

## Networking

- **Two addresses per pod**, both real and both from the `/64` routed to the host. There is no NAT, no port allocation and no encapsulation.
  - The **pod address** lives inside the pod's network namespace. The application's outgoing traffic comes from it. Nothing outside the host can open a connection to it.
  - The **service address** lives on the host's end of the pod's link. Only the supervisor listens on it, and it is the address other services use.
- **Why two.** The supervisor has to sit outside the pod, so that it works the same for a container and for a microVM. With the service address on the host's side, it needs no access to the inside of the pod.
- **Ports on the service address.** `7443` accepts mutual TLS from other services and forwards the decrypted stream to the application's port. `8443` accepts public connections from the edges, for services that have a public hostname.
- **Dependencies are on the pod's own `localhost`.** Each entry of `uses` gets a port there: the application connects in plain text to `localhost:<port>`, and the supervisor carries the connection to the dependency over mutual TLS. The supervisor creates these listening sockets inside the pod's network namespace and serves them from outside it. The address is therefore the same in every pod of every project, and nothing but the pod itself can connect, because nothing else shares its loopback.
- **The spec can name the port.** `uses: [api, main]` assigns ports from `10000` in order. `uses: {api: 10000, main: 5432}` names them, so an application with a fixed configuration finds its database where it expects it, and a port does not move when another connection is added or removed. Any port works that the service does not use itself.
- **Variables say the same.** For every entry of `uses`, the pod also receives `<NAME>_URL` and `<NAME>_ADDR`, for example `API_URL=http://localhost:10000`. A variable the spec sets itself is left alone. There is no DNS and no service discovery inside the application.
- **Endpoints.** The control plane sends each agent, per pod, the service addresses of the pods behind each dependency. The agent writes them to a file the supervisor re-reads when it changes, so a deploy of one service does not restart the services that use it. Connections are spread over the endpoints, and an endpoint that does not answer is skipped.
- **Hostname.** A pod's hostname is its own id. Left to the runtime, it would be the host's name: every pod would be called the same and would learn which host it runs on.
- **IPv4** exists only at the edge.

### Tunnels between supervisors

Two supervisors keep one TLS connection open between them and carry every connection of the application inside it as a separate stream.

- **One handshake per tunnel, not per connection.** The certificate checks happen when the tunnel is opened. An application that opens a connection for every request pays no handshake for it.
- **A small pool of tunnels per pair of pods.** A pair starts with one. When every tunnel between two pods carries 64 connections, another is opened, up to four; a new connection goes to the least loaded. Each tunnel is its own TLS session, so a busy pair can use several cores, and a lost packet holds up only the connections in one tunnel. A pod that uses a service with three pods holds a pool for each and spreads its connections over them.
- **The supervisor runs on several threads.** Encrypting for one tunnel is the work of one thread at a time, so more tunnels only help with more threads. A supervisor has two, or as many as its pod's CPU ceiling up to four. There is one supervisor per pod, which is why the number is small.
- **Agreed in the handshake.** A peer that does not offer tunnels, such as a supervisor started before they existed, is served the old way: one TLS connection per application connection. Pods started by different versions keep talking to each other.
- **A renewed certificate means a new tunnel.** The old one takes no new streams and closes when the streams it carries have ended, so a long-lived database connection is not cut by a renewal. A tunnel also stops taking new streams after an hour.
- **A stopping pod closes its tunnels before its network is removed.** The other side then learns at once, and its next connection goes to another pod. Closed in the other order, the far end would keep sending into a tunnel that leads nowhere.
- **An idle tunnel is probed every ten seconds,** so a peer that vanished without a word, such as a host that lost power, is noticed within about that long.

Not measured yet: how much traffic one tunnel and one thread carry, and so whether 64 and four are the right numbers. The supervisor's work is also not counted against its pod's CPU reservation: it runs outside the container.

What is checked when: a peer's identity is verified when its tunnel opens. A tunnel that carries streams for longer than its certificate's seven days is not cut at expiry.

### What a pod reaches outside

A pod connects out to the internet; nothing connects in to it except through its supervisor.

- **IPv6** leaves as it is, from the pod's own routed address.
- **IPv4** is needed too, because much of the internet has no IPv6: a managed database elsewhere, many APIs. Each pod gets a private IPv4 address, unique on its host and derived from its IPv6 address, and the host translates it to its own on the way out. Nothing reaches a pod over IPv4.
- **Private and link-local ranges are closed.** A pod reaches the internet but not the network its host sits in: other hosts' own services, the control plane's database, a provider's metadata service. Operators close further ranges with `--pod-deny`, where the hosts' own public network belongs. `--pods-reach-private` opens private ranges for development.
- **Names.** A host's own name servers are often reachable from the host only: a local resolver on its loopback, or one in a private range. The agent gives pods the host's name servers that a pod can reach, or `--pod-dns`, or failing both a public resolver, and says so in its log.

### Host firewall

Isolation between pods is enforced by the kernel with rules that never change, whatever pods come and go, because they match the `fy` prefix shared by all pod interfaces:

- nothing new is forwarded into a pod, neither from outside nor from another pod. An application's own port is therefore unreachable for everyone except the supervisor on the same host;
- a pod may send to the host only what supervisors listen for there: port `7443`. The host's own services are closed to pods. The ports that lead to a pod's dependencies are not on the host at all;
- connections a pod opens to the outside world are forwarded normally;
- a pod sends only as itself. A packet from a pod's interface is dropped unless the host would route its source address back to that same interface, which holds for the pod's own addresses and no others. A pod can neither pose as another pod nor send traffic that points back at a stranger.

The agent installs the rules before it starts any pod and refuses to run without them.

## Identity and access

- **CA per project**, created together with the project. The private key stays in the control plane, stored sealed with the master key (see Secrets).
- **Certificate per service.** The identity is a DNS name, `<service>.<environment>.<project id>.fyrtal.internal`. Not one certificate per project: that would make every pod indistinguishable in audit and make one leaked key open everything.
- **Access follows `uses`.** A pod accepts connections only from pods that list its service in `uses` or route a path to it, and every pod of the project may reach the service that takes the project's logs. A web service that does not use the database cannot open a connection to it, even inside the same project and environment. The supervisor makes this check after the handshake, on the name in the peer's certificate, and again for every new stream in a tunnel that is already open, so taking a service out of `uses` closes the way at once.
  - **The list comes from the control plane.** For each pod it sends the identities of its callers, worked out from the specs of the project's pods that exist or are planned, on any host. A planned pod counts, so a callee lets a new caller in before the caller starts; every change to a project's pods raises the generation of its hosts, so the lists follow. The agent writes the list to a file the supervisor re-reads, like the endpoints.
  - **A caller that is not on the list as last read is checked against the file once more** before it is refused: a job is put on the list just before it starts, and the list is otherwise re-read every two seconds.
  - **Older parts keep working.** An agent that writes no list leaves the supervisor at the old rule: any service of the same project and environment. A list that cannot be read keeps the previous one, and with none before it lets nobody in.
  - The environment check stays underneath: since the CA is shared across environments, it is what keeps a preview pod away from the production database.
- **Both sides are verified.** The accepting side checks that the peer belongs to the same project and environment and is one of its callers. The connecting side checks that the other end holds exactly the identity the spec names, so a compromised service cannot pose as another one.
- **The application never sees a certificate.** Certificates are files on the host, read by the supervisor; they are not mounted into the pod.
- **Issuing.** The agent asks the control plane for a certificate for each pod it runs, and again every day. The control plane issues only for pods placed on the asking host.
- **Lifetime.** Certificates last 7 days and are renewed daily. This bounds how long a host keeps working if the control plane is unreachable.
- **Post-quantum transport and P-384 PKI.** All TLS in Fyrtal is backed by `aws-lc-rs`. Internal mTLS connections (supervisor-to-supervisor tunnels, scrape ports, and agent-to-control-plane channels) enforce a strict post-quantum-only TLS 1.3 profile: `X25519MLKEM768` (preferred) and `ML-KEM-1024` key exchange with no classical-only fallback, and 256-bit symmetric ciphers only (`TLS13_AES_256_GCM_SHA384`, `TLS13_CHACHA20_POLY1305_SHA256`), protecting against harvest-now-decrypt-later collection. Internal CAs and short-lived leaf certificates use ECDSA P-384 / SHA-384 keys rotated daily (public ACME CSRs stay P-256 for public CA compatibility).

## People and organizations

An organization owns projects. People belong to organizations, each with a role: a viewer reads, a developer also deploys and sets secrets, an owner also manages members and opens terminals. A person may belong to several organizations and switches between them.

- **A role can be narrowed per environment.** An owner names environments for a member and the most the member may do there: `none`, `viewer` or `developer`. A developer who deploys to `staging` can be a viewer in `production`, or not see it. An environment that is not named is open to the member's role; a limit never raises one.
  - **One check in front of every project's routes,** like the one that holds project tokens to their project, so a route added later is covered. What a request needs follows from what it does: reading needs a viewer, changing a developer, and opening a terminal, running a command, restoring a volume or deleting an owner. Applying a spec is also checked against the environment the spec asks for, so a project cannot be moved into `production` by someone who may not deploy there.
  - Projects in an environment a member may not see are left out of their list.
  - **An API token is held to the limits of the person who made it.**
  - An owner cannot narrow their own role; another owner can.
- **Signing in through a provider.** The operator registers the console with Google, Microsoft Entra ID or GitHub and gives the control plane each client's id and secret; the sign-in page then offers a button per provider.
  - Google and Microsoft speak OpenID Connect, GitHub OAuth. The code is bound to the browser that asked (a cookie holding the `state`) and to PKCE, and the ID token is taken straight from the provider over TLS, which OpenID Connect accepts in place of checking its signature; its issuer, audience, expiry and nonce are checked.
  - **Only an address the provider verified counts.** It finds the person's account, and the provider's own id for them is remembered, so a later change of address at the provider still finds the same account. Microsoft vouches for addresses only within one named tenant, or across tenants with the `xms_edov` claim.
  - **An organization claims its domains.** Someone whose verified address is in one joins the organization when they sign in, with the role the owners chose (viewer or developer), and gets an account if they have none. An owner claims the domain of their own address; a domain belongs to one organization.
  - **An organization can require it.** Then sessions opened with a password do not count in it; API tokens still do. The owner who requires it has to be signed in through a provider already.
  - The provider's second factor stands in for Fyrtal's: someone who signs in through a provider is not asked for their authenticator app's code.
- **An organization's own provider.** Owners connect any OpenID Connect provider by its issuer, a client id and a secret (sealed). Everything else comes from the issuer's discovery document, read when it is saved and at every sign-in. One redirect address serves every organization; a person types their address and its domain finds the organization and its provider.
  - It is trusted less than the installation's providers. It vouches only for addresses in domains the organization claimed, and a session it opens counts in that organization only, so a provider run badly or by someone hostile reaches no other organization, even one its users also belong to.
  - The ID token's signature is checked against the provider's published keys (RSA PKCS#1 and PSS, ECDSA P-256 and P-384; never `none` or a shared secret), besides issuer, audience (with `azp` when there are several), expiry and nonce. An `email_verified` of false is refused; directories that put the address in `preferred_username` or `upn` work.
  - Its discovery, token and key addresses must be HTTPS and resolve to the internet, checked on every request as for alert hooks.
  - A domain is claimed by an owner with an address in it, by one organization only, and never a public mail service such as gmail.com.

- **Signing up.** A person gives a name, an email address and a password. With `FYRTAL_SIGNUP=open` anyone may sign up and gets a new organization as its owner. With `invite`, the default, new people come in only through an invitation. The control plane stores a password as an Argon2id hash.
- **Links are handed over by people unless the installation sends email.** An invitation is a link an owner makes; it works once, for a week. A forgotten password is replaced the same way: an owner makes a link for a member, good for a day. An owner may do that only for someone who belongs to no other organization, because a new password opens every organization the person is in. The installation's operators can make such a link for anyone. With a mail server configured the same links are also sent; see Email.
- **A session is a token like any other,** valid for 30 days, kept by the browser in a cookie that scripts cannot read. The cookie counts only on requests that carry the console's own header, which another site cannot make a browser send. Services run under hostnames that browsers may treat as the same site as the console, so the usual same-site protection alone would not be enough.
- **A session's role is read at every request.** Changing someone's role or removing them takes effect on their open sessions at once.
- **An organization always has an owner.** The last owner cannot leave or step down.
- **API tokens are for programs:** a pipeline, a script, an agent. Anyone can make one, with a role no higher than their own; it is shown once and stored as a hash. A token can be limited to one project (see Deploying from a pipeline). Owners see and revoke all tokens of the organization, others their own.
- **A second factor is each person's own choice.** On their account page a person adds an authenticator app: the console shows a QR code, and a code from the app switches it on. From then on signing in needs the password and the app's current code.
  - The codes are the usual ones: time-based, six digits, thirty seconds (RFC 6238). A code is accepted for the step before and after as well, since clocks differ, and never twice.
  - **Eight recovery codes** are shown once when it is switched on. Each signs in once without the device. They are kept as fingerprints.
  - The app's secret is sealed with the master key, like every other secret in the database.
  - Sign-in asks for the code only after the password was right, and a wrong code counts like a wrong password towards the pause below.
  - Switching it off needs the password and a code. Someone who has lost both device and recovery codes is helped by an operator, who can clear it; their sessions end with that.
  - Switching it on signs out the person's other sessions. API tokens are not affected: a program has no second factor.
  - There is no way yet for an organization to require it of its members.
- **Wrong passwords pause an address.** After five in a row, sign-in for that address is refused for five minutes. The count is per address, not per caller, and is lost when the control plane restarts.

### Email

With `FYRTAL_SMTP_URL` and `FYRTAL_MAIL_FROM` set, the control plane sends plain-text messages through that mail server. Without them it sends nothing and everything works as described above.

- **An address is confirmed before the first deploy.** Signing up sends a link, good for two days. Until someone in the organization has opened theirs, the organization can plan but not deploy. This is what stands between free credit and made-up accounts. Accounts that existed before email was switched on count as confirmed.
- **A forgotten password needs nobody's help.** Anyone can ask for a link for an address; it is good for two hours and works once. The answer is the same whether the address has an account or not.
- **An invitation can be sent to an address.** The link is as before; who uses it is still not checked against the address.
- **A person asks for their own account to be deleted,** with their password. The request waits seven days. Until then they can sign in, the console reminds them on every page, and they can take the request back. Then the control plane carries it out: the person, their sessions and their memberships are gone, and the address can sign up again.
  - An organization with other owners is simply left.
  - An organization the person was the only member of is **closed**: its API tokens and invitations are deleted, and nothing can act in it any more. Its name stays taken, and its invoices and audit log are kept, because accounts have to be.
  - Asking is refused, with the reason, while such an organization still has projects or an unpaid invoice, while the person is the only owner among several members, and for the last owner of the organization that runs the installation.
  - If one of those has come true by the time the week is over, the request is dropped, and the person is told why by email.
  - Audit entries keep the address of whoever acted, including the entries for the request and the deletion. Usage of the closing month is still invoiced at its end.
- **Owners are told of each invoice,** with its number, month and total.
- **Support is told when a customer writes,** at `FYRTAL_SUPPORT_EMAIL` or, without it, the operators' owners. Whoever opened a ticket is told when it is answered. Messages carry a link to the ticket, not its text.
- **Messages go through an outbox.** A message is written to the database in the same transaction as the change it reports, then handed to the mail server; if that fails it is tried again with growing pauses for about a day. Once a message is sent its text is deleted, because it may hold a link that opens an account.
- **One address is written to at most four times an hour** by requests anyone can make, so the forms cannot be used to flood someone.

Not there yet: messages in HTML, a choice of language, notices about a failed deploy or an invoice that is overdue, and handling of messages that bounce.

### Notices

An installation that sends email tells people when something goes wrong, so that the console is not the only place to find out.

| What | Who is told | At most once in |
|---|---|---|
| A deploy failed | whoever started it, if a person of the organization; otherwise its owners | 5 minutes per project |
| A job failed that ran by the clock or by hand | owners and developers | an hour per job |
| A service's container stopped and was started again | owners and developers | six hours per service |
| The month passed the budget an owner set | owners | a month |

- **A job that fails as part of a deploy** is not reported by itself: the deploy fails, and says so.
- **The quiet period is per subject,** kept in one small table. A container that restarts every ten seconds, or a pipeline that fails every minute, produces one message and then silence for a while.
- **A notice is queued in the same transaction as what it reports,** through the same outbox as every other message.
- **Each person can switch them off** on their account page, all or none. Every notice says where.
- **Restarts are noticed from the reports hosts already send:** a pod's restart count rising between two reports that are written anyway. Nothing new is measured.

| A service answers the public with errors: 5% or more 5xx at half a request a second or more | owners and developers | an hour per service |

- **Owners add hooks** besides email. A Slack incoming webhook gets each notice as Slack formats it. Any other HTTPS address gets JSON (`event`, `key`, `subject`, `text`, `link`), signed with a secret shown once: `X-Fyrtal-Signature: sha256=<HMAC-SHA256 of the body>`.
  - Hooks have an outbox of their own, written in the same transaction as the notice and tried again with growing pauses for about a day. Without a mail server, notices still go to hooks.
  - **A hook reaches the internet only.** Its address must be HTTPS; a name that resolves into a private, loopback or link-local range is refused, and the address checked is the one connected to. Redirects are not followed. The address is sealed, because whoever has a Slack webhook can post to the channel.

| A machine that runs the project's pods stopped reporting, or reports again | owners and developers | 10 minutes per project |
| A certificate has under 14 days left and could not be renewed | owners | a day per hostname |

Not there: a choice of which notices to get, PagerDuty's own format, and a notice when a first certificate cannot be issued.

### Billing

An organization pays for what its projects' specs reserve, for as long as they reserve it; nothing is metered. Every change to a reservation is recorded with its time by a trigger in the database, a month's invoice is those records multiplied by prices, and credit is taken off before anything is owed. Payment itself is outside the platform for now: an operator records that an invoice was paid. `BILLING.md` has the model, the prices, what is built and what is not.

### Support

A customer writes a ticket to the people who run the installation: a subject and a thread of messages. It belongs to the organization, so every member reads it and may write in it. On the other side is anyone in the operators' organization.

- **A ticket is always someone's turn.** `open` waits for support, `answered` waits for the customer, `closed` waits for nobody. Writing in a ticket hands the turn over, so a closed one is reopened by writing in it; either side may close it.
- **The console shows each side how many tickets wait for it.** With email on, each side is also sent a message when the other writes; see Email.
- **Operators cannot look into a customer's project.** When a ticket names one, the project's state at that moment goes along: revision, host, reservation, the latest deploy with its message, and each pod with its phase, health, restarts and the reason it last ended. Whoever answers sees what the customer saw; the customer is not shown it back.
- **A customer sees "Support", not a name.** Operators see which of them answered.
- A token held to one project reaches no tickets. An organization may have fifty open at once.

### What one organization sees of another

Nothing. Every query for a project carries the organization. Beyond that:

- **Operators are a separate thing from owners.** The organization the installation starts with runs it. Only its owners see hosts, zones, all volumes and the list of organizations. An owner of any other organization is refused there.
- **Default hostnames carry the organization.** A customer's public service is `<service>-<project>-<organization>.<apps domain>`, so two organizations may each have a project named `shop`. The operators' own projects keep `<service>-<project>`. An organization's name is therefore held to what a hostname allows.
- **The audit log is per organization.** Operators also read what the installation did on its own.
- **Limits.** An organization's projects may together reserve up to a set amount of vCPU, memory and storage. A new organization gets the installation's defaults; operators change them per organization. A deploy that would grow a project past the limit is refused; lowering a limit stops nothing that runs.

## Public traffic

There is no TLS-to-TLS hop. The edge reads the server name from the first packet of a connection (reassembling fragmented post-quantum QUIC Initial `ClientHello` datagrams when needed) and forwards the raw bytes to the pod. The supervisor terminates public TLS (HTTP/1.1, HTTP/2, and HTTP/3 over QUIC) with a public certificate and no client-certificate requirement — offering post-quantum hybrid key exchange first (`X25519MLKEM768`, `SECP256R1MLKEM768`) with automatic classical fallback (`X25519`, `P-256`, `P-384`) and 256-bit-first cipher preference — and passes the requests on to the application as plain HTTP/1.1 or h2c.

- **The edge never sees plaintext and holds no certificates.** It is a separate program on every host, with no TLS library linked in.
- **The edge routes by a table the agent writes.** The control plane sends every host the same table: each public hostname with the addresses of the pods that serve it. Only healthy pods that are in use are listed.
- **The application is told who is calling.** Its own peer is always its supervisor, so the supervisor adds the caller's address to every request as `X-Forwarded-For` and `X-Real-IP`, and `X-Forwarded-Proto: https`. Whatever the caller sent under those names, or as `Forwarded`, is removed first, so an application can believe them without knowing which proxies to trust. A WebSocket and the like work: the request that asks to switch protocols carries the headers, and after both sides agree the bytes pass untouched.
- **The address comes from the edge, and only from the edge.** The edge starts every connection with a PROXY protocol header naming the caller. A pod's public port can be reached by others than the edge, so the header is believed only with a signature: a keyed digest over the time and the addresses, made with a key the control plane gives to the edges and to the pods that have a public port, and to nobody else. A connection without a good one is closed before anything is read from it. A signature is good for two minutes, so one that is overheard cannot be used for another caller, nor for long. The key travels to hosts over the agents' connection and sits in files only their owner can read; it does not change by itself yet.
- **What this costs.** The public port now understands HTTP instead of copying bytes, so only HTTP can be published, each request goes to the application over a connection of its own, and the figure the console calls "connections" for a public hostname counts requests.
- **The control plane obtains public certificates through ACME** and hands certificate and key to the hosts that run the service, sealed like secrets. The key reaches only the pods of that service.
- **Proof of ownership is served by the edges.** The answer to an HTTP-01 challenge is added to the routing table; the control plane waits until every reporting host has it before it asks the authority to check. Everything else on port 80 is redirected to HTTPS.
- **Without an ACME directory, the installation issues certificates itself.** Browsers do not trust them; the console says so. This exists so the whole path can be built and tested without a public name.
- **A hostname belongs to one project.** A second project that declares it is refused.
- **A service gets a hostname in two ways.** `host:` names one of the customer's own; `public: true` gives it `<service>-<project>` under the installation's domain.
- Default hostnames for customer applications live under `fyrtal.dev`, for example `api-acme.fyrtal.dev`. The console and website stay on `fyrtal.cloud`, so customer code cannot read console cookies.
- Each hostname gets its own certificate. A wildcard certificate is not used: its private key would have to sit on every host.
- `fyrtal.dev` should be submitted to the Public Suffix List. This makes browsers isolate cookies between customers' subdomains, and it lifts the Let's Encrypt limit of about 50 new certificates per week that otherwise applies to the whole domain.
- **The console uses the same mechanism.** Given a hostname, the control plane serves the console and the API over HTTPS with a certificate obtained the same way, and answers on port 80 only with challenge answers and a redirect.

Accepted limits: no caching, no WAF, balancing per connection rather than per request.

## Runtime

- **MVP:** podman, behind a runtime interface. It has no daemon, pulls images itself, and can start a container inside a network namespace the supervisor has already created.
- **Next:** our own image store with `crun` or `youki` called directly.
- **Later:** Firecracker as a second runtime for anything that runs untrusted code, built on the same image store.

Two rules learned from the first working supervisor:

- **The image is pulled before the container is started, as a separate step.** Otherwise the pod counts as running during the download and health checks fail against a container that does not exist yet.
- **Cgroups are requested explicitly on every run.** A host whose podman is configured with cgroups disabled runs containers with no CPU or memory limit and reports no error, which would silently break both isolation and billing.

What a container may do is stated on every run too, so it does not depend on the host's configuration:

- **Its root holds eight capabilities:** owning and reading files regardless of their owner, switching to another user, binding a port below 1024, and signalling its own processes. That is what the usual images need to prepare their files and drop to an ordinary user. Everything else is gone: raw sockets, changing the network, mounting, loading kernel modules, tracing other processes.
- **No program in it can gain privileges** its parent did not have, whatever files the image contains.
- **At most 4096 processes and threads,** so an application that multiplies without end exhausts itself and not the host.

Not yet: a user namespace per pod (root in a container is still the host's root, held back by the above), and a limit on disk I/O.

Images are only pulled, from ghcr and other registries. Fyrtal does not build images. Registry credentials belong to a project; see Deploys, Images.

### Serverless Wasm runtime (`fyrtal-wasm`)

Containers reserve CPU and memory even when idle. For event-driven endpoints, webhooks, lightweight APIs, and scheduled tasks that should cost nothing at rest and start in under a millisecond, Fyrtal runs a separate unprivileged daemon (`fyrtal-wasm`) on compute hosts enabled with `--wasm`.

```yaml
spec:
  functions:
    webhooks:
      image: ghcr.io/acme/webhooks:1.2
      host: hooks.example.com
      uses: [api, main, cache]
      egress:
        - "https://api.stripe.com"
      schedule: "*/15 * * * *"
      maxMemory: 64Mi
      timeoutMs: 5000
      maxConcurrency: 64
```

- **One shared daemon, zero changes to the edge.** All functions on a compute host share a single `fyrtal-wasm` process bound to the reserved IPv6 address `<pod-prefix>::f000:1`. Because it listens on the same ports as a pod supervisor, `fyrtal-edge` routes public hostnames to functions by SNI without knowing whether the target is a container or WebAssembly:
  - **`:8443` (public TLS)** verifies Fyrtal's signed PROXY v2 header from the edge, selects the hostname's public certificate by SNI, and dispatches the HTTP request to the matching function.
  - **`:7443` (project mTLS)** peeks the TLS `ClientHello` SNI to choose the target function's project CA and leaf certificate, completes mutual TLS, and checks the peer SAN against the function's caller allowlist before invoking it.
  - **`<runtime_dir>/control.sock` (mode `0660`)** accepts newline-delimited JSON `invoke` requests from `fyrtal-agent` for control-plane cron schedules (`POST /.fyrtal/cron`) and manual `POST /v1/projects/{name}/functions/{func}/invoke` calls.
- **WASI 0.2 and Fermyon Spin OCI compatibility.** `fyrtal-wasm` embeds Wasmtime's component model (`wasi:http/proxy`) and pulls standard OCI Wasm and Spin registry artifacts (with per-project registry credentials). Downloaded components are precompiled ahead-of-time into `<state_dir>/cache/aot/<sha256>.cwasm` so invocations instantiate directly from native machine code.
- **Per-request isolation and hard caps.** Each invocation runs inside a fresh Wasmtime `Store` that is dropped when the response finishes:
  - **Memory (`maxMemory`, `4Mi..=256Mi`, default `32Mi`)** enforced via `StoreLimits`.
  - **CPU / wall time (`timeoutMs`, `100..=30000 ms`, default `5000 ms`)** enforced via epoch interruption driven by a dedicated OS thread ticking every `10 ms`, so tight guest loops cannot starve Tokio workers or bypass timeouts.
  - **Concurrency (`maxConcurrency`, `1..=1024`, default `64`)** bounded per function per host by a non-blocking semaphore (returning `429` when saturated).
- **Deny-by-default outbound policy.** Guests have no raw sockets and no implicit internet access:
  - **`uses:` HTTP services and functions** are intercepted in `wasi:http/outgoing-handler` and dialled over project mTLS (`:7443`) using the function's own project certificate (generated locally by `fyrtal-agent` and signed via `/v1/agent/functions/{id}/certificate`).
  - **External HTTP (`egress:`)** requires exact `scheme://host[:port]` origins (no wildcards). Before connecting, resolved IP addresses are filtered against SSRF ranges (loopback, RFC 1918, link-local/metadata `169.254.0.0/16`, CGNAT, IPv6 ULA/link-local, and IPv4-mapped IPv6).
  - **Direct database WIT bindings (`fyrtal:data@0.1.0`).** When a function lists a project database (or its `-read` replica or `-pooler`) in `uses:`, `fyrtal-wasm` exposes `fyrtal:data/postgres` (native PostgreSQL v3.0 wire protocol with SCRAM-SHA-256, MD5, Cleartext, and parameterized Extended Query) and `fyrtal:data/redis` (native RESP2) over project mTLS. Guests pass only the logical binding name (such as `"main"` or `"cache"`); derived database passwords stay strictly in host memory and are never injected into `wasi:cli/environment`.
- **Handoff, logs, and hardening.** `fyrtal-agent` writes `<runtime_dir>/desired.json` atomically (mode `0640` on tmpfs) with specs, secrets, endpoints, allowlists, and certificates, and reads per-function health and invocation counters from `<runtime_dir>/status.json`. `fyrtal-wasm` runs unprivileged as `fyrtal-wasm` under strict systemd sandboxing (`NoNewPrivileges`, `ProtectSystem=strict`, `PrivateDevices`, `ProtectHome`), and captures guest stdout/stderr into rotating JSONL files (`<state_dir>/logs/<fn-id>.jsonl`) tailed on demand through the same log pipeline as pods.
- **Zero idle reservation.** Functions live in their own `functions` table (avoiding the per-pod `service_address` unique index), reserve `0 vCPU` / `0 MiB` against host capacity and organization quotas, and are excluded from Cargo `default-members` so building the core binaries stays fast unless `-p fyrtal-wasm` or `--workspace` is requested.

## Zones and hosts

A **zone** is a set of hosts in one location, close enough that copying snapshots between them is fast. Every host belongs to exactly one zone. A project lives in one zone, which the spec names with `spec.zone`.

Regions, as groups of zones, can be added above this later. The MVP has one zone.

### Host metadata

Each host is registered in the control plane with:

| Field | Purpose |
|---|---|
| zone | where it is |
| architecture | `amd64` or `arm64` |
| provider and provider server ID | power-off through the provider's API during failover |
| hardware model, threads, memory, volume space | capacity accounting |
| state | `active`, `cordoned` (no new placements), `draining` (cordoned, and its projects without volumes are being moved away). Beside the state, `down_since` is set while the host is not heard from (see Host failure) |
| agent version | detecting hosts that lag behind |
| wasm | `true` when `fyrtal-wasm` is enabled and running on the host |
| labels | free-form, for future placement rules |

The agent reports the measured values; the control plane keeps the declared ones and flags a mismatch.

### Zone status

The control plane computes, per zone and per architecture:

- **hosts** by state;
- **capacity:** total, reserved by projects, and free, for vCPU, memory and volume space;
- **largest project that still fits.** Because a project must fit on one host, total free capacity is misleading: 20 free vCPU spread over four hosts cannot take a 10-vCPU project;
- **failover readiness:** whether the zone can re-place every project of its largest host onto the remaining hosts of the same architecture;
- **snapshot replication lag**, the worst case across volumes;
- **zone state:** `open`, `limited` (only small projects fit), `full` (no new projects), `maintenance`.

### Admission rule

The scheduler accepts a placement only if, afterwards, the zone would still survive the loss of any single host. This is the exact form of the "failover headroom" that the price calculation assumes: half of the hardware with two hosts, a fifth with five.

When the rule cannot be met, the plan fails with the zone's state and the largest project that would fit, instead of placing the project without a recovery path.

### One zone is one failure domain

In the MVP, snapshots are replicated to another host in the same zone. This protects against the loss of a host, not of the location. Before outside customers arrive, snapshots need a copy outside the zone as well.

## Host architectures

Hosts are either `amd64` (x86-64) or `arm64`. The platform treats architecture as a property of the host and of every image, from the start.

- **Every host reports its architecture.** The scheduler only places a pod on a host its image supports.
- **Images are resolved per architecture.** When the plan is built, each tag is resolved to its image index, and the plan records which architectures the image offers and the digest for each.
- **A project has one architecture per environment.** This follows from "a project lives on one machine": all of its images must share at least one architecture. If they do not, the plan fails with the list of images and what each supports.
- **The spec may pin it.** `spec.arch: amd64 | arm64` is optional. Without it, the scheduler chooses among the architectures all images support, and the plan shows the choice.
- **No emulation.** An image is never run on a foreign architecture.
- **Failover stays within an architecture.** A project is restored only onto a host of the same architecture, and snapshot replication is paired the same way. Each architecture in use therefore needs at least two hosts.
- **Changing architecture is a migration, not a deploy.** Stateless pods move freely once their images support the target. A database moves by dump and restore, not by copying its volume: PostgreSQL's on-disk files are not guaranteed portable across architectures.
- **Fyrtal's own binaries are built for both.** The agent, supervisor and edge are compiled for `amd64` and `arm64` in CI, and the PostgreSQL image is published for both.

The control plane itself can run on either.

## Volumes and the database

- Each host has one **volume pool**: a directory on a filesystem that can take atomic snapshots. A volume is a directory in it, with its live data and its read-only snapshots side by side.
- A volume has a size limit equal to the requested size. A host that cannot enforce limits refuses to manage volumes unless it is explicitly started in an unlimited mode meant for development.
- Snapshots are taken every 5 minutes; the newest are kept and older ones deleted.
- **A snapshot is also taken before a new database pod starts on a volume,** so a new version that damages the data can be undone.
- **Putting a database back.** An owner names one of the volume's snapshots. The host stops the database, keeps the data as it is in a snapshot of its own, replaces it with a writable copy of the named snapshot, and starts the database again; PostgreSQL then recovers as it would after a power cut, which is what a snapshot of a running database looks like. Because the state just before is kept, a restore to the wrong moment is undone by another restore. While a restore waits, no snapshot of that volume is deleted. A restore that cannot be done is reported with its reason and not tried again.
- **A volume belongs to the project, not to a pod.** Its id depends only on the project and the database's name, so it stays while the database's pods are replaced.
- **A volume is never deleted as a side effect.** When its database leaves the spec, or the project is deleted, the volume is marked detached and keeps its data until someone removes it on purpose.
- **Volume space is part of placement.** A host promises at most 40% of its pool to volumes: half of the pool is kept for the snapshots it receives from its peer, and a fifth of the rest stays free.

**The filesystem is behind an interface, and the choice is open again.** ZFS was the first choice: atomic snapshots, incremental replication built in, cheap per-dataset limits, long use under PostgreSQL. Its cost is a kernel module outside the mainline kernel. The development environment's kernel has no ZFS but does have btrfs, which offers the same three things and is in the mainline kernel, so btrfs is what is implemented and tested today. Whether production hosts run ZFS, btrfs, or either, is to be decided on real hardware, where both can be measured under a database.

### Databases

- A database in the spec becomes one pod on a volume: PostgreSQL, or Redis (below). It is an ordinary pod: same supervisor, same identity, same mutual TLS on the way in.
- **The platform generates the password.** It is random, never shown, stored sealed like any secret, and delivered only to the database and to the pods that use it.
- **A service that uses a database gets a ready address.** `<NAME>_URL` holds a full `postgres://` address including the password, pointing at the pod's own local port; when the service uses exactly one database it also gets `DATABASE_URL`. Both are delivered as secrets, not as plain variables. A variable the spec sets itself is left alone.
- **A database pod receives none of the users' secrets**, only its own password.
- The application speaks plain PostgreSQL protocol to its supervisor; encryption and authentication of the peer happen between the two supervisors, as for any service.
- The image is the official PostgreSQL image for now. An image of our own, with WAL archiving for point-in-time recovery, comes later.
- A pod with a volume is pinned to its host and cannot run as two copies, so updating it means a short restart.
- PostgreSQL is an ordinary pod with a volume. A whole-volume snapshot is safe for it: it recovers from its own journal.
- Data loss on host failure equals the snapshot interval. Point-in-time recovery is not available this way; it needs WAL archiving, which can be added inside the database image later without changing the platform.

**Redis** is the second engine, `engine: redis`, for what applications keep beside their main database: queues, sessions, caches that should survive a restart.

- **It keeps its data.** Every write is appended to a file on the volume, so a restart, a snapshot and a restore work as for PostgreSQL.
- **A service that uses it gets `<NAME>_URL`,** and `REDIS_URL` when it is the only Redis the service uses: `redis://default:<password>@localhost:<port>/0`. The user is named because Redis's own client does not sign in with a password alone in an address.
- **When memory is full, writes are refused.** Three quarters of the pod's memory limit is Redis's own ceiling, and nothing is thrown away to make room. An application that used Redis as a cache that forgets its oldest entries will see errors instead; choosing that behaviour is not in the spec yet.
- **Copying data in is for PostgreSQL only.** A newer Redis reads an older one's files, so its version may change freely; the engine under a database's name may not.

**SQLite** is the third engine, `engine: sqlite`, for applications written against a SQLite file that must now be shared by several pods, such as one moved from a platform that offers SQLite as a service.

- **It is a server, not a file on a shared disk.** A SQLite file cannot be opened safely from several hosts, so one pod runs libSQL's server (`sqld`) with the file on its volume, and everything else reaches it over HTTP with a libSQL client. The pod and its volume are as PostgreSQL's: snapshots and putting one back work the same way.
- **A service that uses it gets `<NAME>_URL` and `<NAME>_AUTH_TOKEN`,** and `SQLITE_URL` and `SQLITE_AUTH_TOKEN` when it is the only SQLite database the service uses. The address is `http://localhost:<port>` and is no secret; the token is. They are two variables because a libSQL client takes them apart.
- **The server is given a key, not a password.** It checks tokens against the public half of an Ed25519 key pair; the tokens are signed with the private half, which never leaves the control plane. Both are worked out from the password the platform keeps for every database, so nothing more is stored. The console's read-only queries use a token the server lets only read.
- **One server.** Read replicas and point-in-time recovery are not built for it; a spec that asks for them is refused with that reason. Encrypted backups to a bucket, restore, CLI `shell`/`dump`/`load`, and the `fyrtal:data/sqlite` interface for functions work as for PostgreSQL.

Object storage is the exception to "one machine": it is a separate shared service and does not belong to a project's host. It is not part of the MVP.

## What the edge says about its load

The edge holds no keys and answers nobody but the clients it routes, so it has no page to ask. It counts as it works: connections taken and open on each port, bytes each way, QUIC datagrams, and every connection it did not pass on, by reason (every slot taken, too many from one address, a name nothing serves, no pod answering). Every five seconds it writes those to `stats.json` beside its routes file, with how fast the main ones grew since the last time.

The host's agent passes the file on with its own report, unless it is older than half a minute: an edge that has stopped leaves its last file behind. The control plane keeps the latest report of each edge and ten minutes of history in memory, as it does pods' usage, and `GET /v1/hosts` gives each host's and the sum of all. Nothing is stored: after a restart of the control plane the numbers are back within one round of reports, and the history starts again. With several control planes each has heard only from the hosts that report to it.

Counters start at zero with each new edge process, so "since the edges started" is not "ever".

## Scheduling and control

- The control plane knows which hosts have free capacity and which architecture each one is, picks one for the project, and writes tasks into a queue (a table in its database).
- The agent keeps a long-lived outbound connection and pulls its tasks. Hosts expose no inbound control port.
- The agent stores the desired state locally, so pods come back after a host reboot even when the control plane is down.
- **What travels is the whole wanted set, not individual tasks.** Each host has a generation number that the control plane raises whenever the host's pods change. The agent holds a long poll that answers as soon as the generation differs from the one it has, and receives the complete list of pods the host should run. A lost or repeated message therefore cannot leave a host half-updated: the agent always converges on the latest set.
- **Pods are replaced, never modified.** A pod's id is derived from everything that defines it, so a change to its image, command, environment or resources yields a new pod and removes the old one.
- **Supervisors outlive the agent.** They are started detached, and a restarted or upgraded agent finds them again through their pid files, checking the process's command line so that a reused pid is never mistaken for a supervisor.
- People sign in with a password and get a session; programs use API tokens. See People and organizations.

### The channel between agent and control plane

- **A platform CA**, separate from every project CA, certifies hosts and the control plane's listener for agents (ECDSA P-384 / SHA-384). Its key is sealed with the master key.
- **Two listeners.** People and tools use one API (post-quantum-first TLS with classical fallback); agents use another, on its own port, which enforces the same strict post-quantum-only mTLS profile (`X25519MLKEM768` / `ML-KEM-1024`, 256-bit TLS 1.3 ciphers, no classical key-exchange fallback). No agent route exists on the user API.
- **A host is its certificate.** The identity is `<host id>.hosts.fyrtal.internal`. There are no agent tokens. A certificate from a project CA is not accepted here, so a service can never pose as a host.
- **Registration is the one call without a certificate.** The host shows the enrollment secret, which is checked before the request is even parsed, and receives its first certificate.
- **The agent trusts only the platform CA** it was installed with, not the system's certificate store.
- **Private keys never travel.** The host generates its own key and each pod's key, and sends signing requests. The control plane takes only the public key from a request and decides the identity itself; names inside a request are ignored.
- **Certificates last seven days and are replaced daily**, with a new key each time, for hosts as for pods.
- **Removal wins over validity.** A host deleted from the database is refused even while its certificate is still valid.

### What keeps the control plane's load flat

The control plane is one process and one PostgreSQL database. Four rules keep its work from growing with every pod and every host:

- **A report is written only when it changes a decision.** Hosts report every three seconds, and nearly every report repeats what is known with new usage numbers. The latest report of every pod is held in memory and served from there. The database is written when a pod's phase, health, restart count or way of ending changes, and otherwise once in fifteen seconds, and all of one host's changes go in one statement.
- **Pods and routes have separate generations.** A host's pods have a generation per host; the edges' routing table has one for the whole installation. Each half of a host's wanted state is sent only when its own generation changed. A new public route reaches every edge without any host fetching its pods again, and a change to one project wakes only the hosts that run it.
- **A lock per project.** Deploys, secrets and rollout steps of one project wait for each other; different projects do not. One short lock, shared by all, covers only the choice of host and addresses.
- **Usage samples are written in batches,** one statement per host report for the pods that are due, and cleared once a minute.

The memory of latest reports is a cache, not state: after a restart it is empty and fills within one round of reports. It is also why there is one control-plane process; two would each see only the hosts that report to them.

None of this has been measured under load. The reasoning is in the queries: at ten thousand pods on a hundred hosts, the steady work is about a hundred small statements a second.

## Deploys

A deploy is planned in one step and carried out in many. Planning decides the host, reserves the new pods with their addresses and marks the pods that will go; nothing reaches a host yet. A driver in the control plane then moves the deploy forward, and all of its state is in the database, so a control plane that restarts continues where it was.

The order is fixed:

1. **Databases.** A database owns its volume, so its old pod stops before the new one starts. This is the only step that interrupts anything.
2. **Jobs** marked `run: beforeDeploy`, one after another. A job that fails, or runs longer than its `timeoutSeconds`, ends the deploy while the old version is still serving.
3. **Services**, each after the services it uses. The new pods start next to the old ones and receive no traffic. Once all of them are healthy, callers' address lists and the edges' routes switch to them in one step.
4. **Functions.** Planned serverless Wasm functions first become `starting`: their hosts' `fyrtal-wasm` pulls, compiles and checks them (a `wasi:http/proxy` whose imports the host provides) without routing anything to them. Once every host reports them loaded, they are activated and superseded revisions of the same function name are dropped in one step, so `fyrtal-wasm` swaps its routing table atomically while callers and edges are bumped. A function that cannot be loaded, or is not loaded within the rollout timeout, fails the deploy and leaves what was serving in place.
5. **Cleanup.** The old pods are stopped once every host has confirmed the new address lists and five seconds have passed for connections that were just being opened. Each then gets its normal stop grace period. Any functions removed from the spec are deleted and hosts are notified.

A pod has one of four states: `planned` (reserved, not sent to its host), `starting` (on the host, used by nobody), `active` (in address lists) and `draining` (running, in no address list).

- **A deploy that fails leaves serving pods in place.** Pods it had started are removed. Services it had already switched stay on the new version; the console says which step failed.
- **Failures are noticed early.** A pod that cannot start (an image that cannot be pulled) or whose container exits three times ends the deploy at once; otherwise a step gives up after ten minutes.
- **One deploy per project at a time.** A second one is refused. A deploy can be cancelled. Applying the same spec after a failed or cancelled deploy is a new attempt.
- **A changed secret is a deploy without the jobs.** If a deploy is going on, it starts when that one has ended.
- **Moving a project to another host is a deploy too.** Its pods get new ids on the new host, callers switch across hosts, the old pods stop.
- **Address lists hold healthy pods only.** When none of a service's pods is healthy, all are listed.
- **The host must have room for both versions.** While a service is replaced, its old and new pods run side by side, and the old pods of the service before it may still be finishing requests. A deploy is refused, and a plan says so, when the host cannot hold the project plus its two largest replacements, or its largest job that runs before the deploy.

No autoscaling in the MVP.

### Jobs

A job is a pod that runs once. Each run is a new pod, and its outcome is kept after the pod is gone; its log stays on the host for an hour. Any job can also be started by hand. A job's supervisor that dies mid-run is started again, so a job may run more than once and should tolerate that.

**A job can run by the clock:** `run: schedule` with `schedule: "0 3 * * *"`, the five fields of cron, in UTC. Numbers, `*`, ranges, lists and steps are understood; names and shorthands such as `@daily` are not. The control plane keeps one row per scheduled job saying when it is due next, written when a spec is applied, so finding what is due is one small query and no spec is read until something is. Three rules decide the awkward cases:

- **A run is never started on top of another of the same job.** If the earlier one is still going when the next is due, that occurrence is left out.
- **A deploy is not interrupted.** A job that comes due during one runs right after it.
- **Time lost is not made up for.** After the control plane was away for an hour, a job due every five minutes runs once, not twelve times.

The clock is the control plane's: a scheduled job starts within about ten seconds of its minute, plus the time its pod takes to start. A job that is taken out of the spec stops being due when that spec is applied. Serverless functions with `schedule:` share the same `job_schedules` table so multi-host functions still fire exactly once per tick, invoking one active host via `fyrtal-agent` → `fyrtal-wasm` `control.sock` (`POST /.fyrtal/cron`).

### Images

Images are only pulled. Credentials for a registry belong to a project and are kept like secrets: written, never read back, opened only in the answer to the host that pulls. The supervisor writes them to a file for the length of the download.

**An image on the host is not thereby available to every project.** Another project's private image may be there. A project must have pulled an image itself, with its own credentials, before a local copy is used for it.

## Health checks

Three kinds, in order of preference:

- **A command** the supervisor runs inside the container; exit code 0 means healthy. This works for every pod, including workers that listen on no port.
- **An HTTP path** on the service's port, requested by the supervisor from outside the container; any status below 400 means healthy. The image needs no tools for this.
- **Nothing declared, but a port:** the pod is healthy once the port accepts a connection.

A pod with no check and no port is healthy while its process is running. Health decides when a deploy switches to a new pod and whether a pod is in address lists.

**An application that stays unhealthy is restarted.** A container that was healthy and has been unhealthy for a minute is stopped, with its normal grace period, and started afresh; the pod says why it was restarted. A container that has not been healthy once since it started is given ten minutes, because starting may take long and a deploy waits as long. Jobs are never restarted for this.

## Host failure

**Built: noticing, routing around it, and telling people.**

- **A host that has not reported for 30 seconds is marked down.** That is recorded on the host (`down_since`), beside its state: cordoned and draining are a person's decisions, down is an observation.
- **Its pods leave every address list.** All hosts are told to take in their lists and the edges' table again, so an edge on another host stops handing connections to the silent host's pods, and so do callers inside. A service with a pod on another host keeps answering. A service with all its pods on the silent host keeps its addresses, as with unhealthy pods: a caller that is refused learns more than one with nowhere to go.
- **Whether a host is down is a state, not a question asked of the clock when a list happens to be made.** Before, a list made while a host was silent left its pods out and nothing made the list again when the host was back.
- **The same happens the other way when it reports again.** Its pods return to the lists as they report healthy.
- **People are told both times.** The operators, with the projects on the host and which of them have a service with no pod elsewhere; and the owners and developers of each of those projects, with which services are gone and which still answer. Both go by email and through hooks, at most once in ten minutes per host or project. The audit log has `host.down` and `host.back`.
- **A pod on a down host shows as `lost`** in its project, whatever it last said.
- **One instance of the control plane does this,** the one that leads, every five seconds.

**Not built: recovery.** The steps below are the design.

1. The control plane waits 10 minutes for the host to return. A reboot is faster than a restore and loses no data.
2. It powers the server off through the provider's API and waits for confirmation. A host that only lost connectivity must not keep running a second copy of the database.
3. It restores the project on the other host from the latest replicated snapshot and repoints the edge.

If the power-off cannot be confirmed, nothing is automatic: a person is alerted. Until this exists, a down host's DNS record still sends visitors to its edge, and removing it is by hand.

### What the operators are told

What goes wrong with the installation itself is told to the owners of the organization that runs it, as notices like any other: by email where the installation sends email, and through that organization's hooks. Each also leaves a line in the control plane's log.

| What | From | At most once in |
|---|---|---|
| A host stopped reporting, or reports again | the watch loop | 10 minutes per host |
| A filesystem of a host is 85% full, and again at 95% | the host's reports | six hours, and one hour |
| A host reports but its edge has stopped | the host's reports | 10 minutes per host |
| An edge holds 80% of the connections it may on a port | the host's reports | an hour per host |
| A database's backup failed | the job's end | an hour per database |
| A public certificate has under 14 days left and its renewal failed | the watch loop, every 10 minutes | a day per hostname; the project's owners are told too |

- **A host says how full its filesystems are** with every report: where pods live, where images are kept, the volume pool and the system's own, each filesystem once. The Hosts page shows them.
- **What comes from reports is looked at when the report arrives,** by whichever instance of the control plane received it, and taken to the database at most every five minutes per subject, so a report every three seconds costs no query while nothing is wrong.

## Secrets

- The control plane has one **master key**, kept outside the database and its backups. It already seals every project's CA key. A sealed value is bound to what it is and whom it belongs to, so it cannot be moved to another row and still open.
- Each project has its own random key, created with the project and stored sealed with the master key.
- A secret's value is sealed with its project's key and bound to the project and the secret's name.
- Deleting a project's key destroys all of its secrets at once.

A value can be written and replaced, never read back: no route of the API returns it. Along its way to the application it is never in the clear on persistent storage:

| Place | Form |
|---|---|
| Control plane database | sealed with the project's key |
| Between control plane and host | inside the mutual TLS channel, only to the host that runs the project |
| Agent's copy on the host | sealed with a key that belongs to the host |
| From agent to supervisor | a pipe: not a command line, not a file |
| Supervisor | memory, and an env file under `/run`, owner only, removed when the pod stops |
| Application | environment variables |

Rules that follow:

- **A pod's spec carries only the names** of its secrets. Values travel separately.
- **A pod never starts without its secrets.** A deploy that names a secret nobody has set is refused before anything changes, and a supervisor that was not given a listed secret refuses to start the container.
- **A new value replaces the pods.** Secret versions are part of a pod's identity, so writing a secret the running spec uses replaces the project's pods at once. No separate deploy is needed.
- **A secret in use cannot be deleted.** It has to leave the spec first.
- **A host that loses its key recovers by itself.** It cannot open its copy, so the pods that need secrets do not start; the agent then asks the control plane for everything again.
- **The audit log records that a secret changed, never its value.**

What this does not protect against: root on the host can read the env file and the environment of running processes, and the host's sealing key sits on the same disk as the copy it seals. The sealed copy keeps values out of backups and stray reads of the state directory; it is not a defence against someone who controls the host.

The CA key is not used for encryption: it is a signing key, and tying secrets to it would force re-encryption on every CA rotation.

## What is known about a running pod

The supervisor sits where every connection passes and next to the container's cgroup, so it can report on a pod without anything installed in the image. It measures every five seconds and writes the result into the pod's status, which the agent reports as before.

- **Usage:** vCPU in use, the share of time the container was held back at its CPU ceiling, memory in use and its peak. Read from the container's cgroup.
- **Traffic, per connection of the map:** for each dependency, for connections from other services and for connections from the public, how many are open, how many were opened and failed, and bytes in each direction, with rates over the last interval. Counted where the supervisor copies the bytes.
- **Why a container ended:** the runtime is asked before the container is removed. "It used more memory than its limit and was killed" is stated in words, not left as exit code 137.
- **A short history:** the control plane keeps one sample per pod every ten seconds for an hour, in its own database. This is for a small graph next to the pod, not a monitoring system.
- **A command inside a pod, for scripts:** one command, without input, for up to thirty seconds, with its output returned. It travels the same way as a request for logs. Only owners may run one, and every command is written to the audit log.

Not known: anything per request. The supervisor passes bytes and does not read HTTP, so there are no status codes, paths or latencies.

## Metrics for a collector

Applications that count things themselves usually offer the numbers in the Prometheus text format. Fyrtal does not store them and does not require them. It gives a collector inside the project a way to read them, and nothing happens unless the spec asks for it twice:

```yaml
services:
  web:
    image: ghcr.io/example/web:1.4.2
    port: 8080
    metrics:
      path: /metrics      # required
      port: 9090          # optional; the service's own port when left out
  collector:
    image: grafana/alloy:v1.5.0
    scrapes: true
```

- **`metrics` says where a service's numbers are.** Its port may differ from the service's one port, because the supervisor reaches every port of the pod.
- **`scrapes: true` lets a service read them,** for every pod of the project and environment that declares `metrics`. Its supervisor opens port 9900 on the service's own `localhost` and sets `FYRTAL_SCRAPE_URL` to it.
- **`/targets` there is the list of pods,** in the form Prometheus reads for HTTP service discovery. Each pod is a target of its own, with labels for service and pod, so `up`, scrape duration and relabelling work as usual. The list follows the pods: a replica that is added appears without the collector being restarted.
- **`/pods/<pod>/metrics` is that pod's metrics, read at that moment.** The request travels through a mutual TLS tunnel to the pod's supervisor, which listens on a port of its own for this (7444, next to 7443) and passes it on to the application's metrics port. An answer is cut off at 32 MB, and a pod has ten seconds to begin answering.
- **Only scrapers are let in.** The receiving supervisor checks that the caller's certificate is from the project's CA, of the same environment, and names a service with `scrapes: true`. Any other service of the same project is refused, and a pod cannot connect to that port itself: the host firewall admits pods to port 7443 only.
- **The control plane is not in the path.** It tells supervisors who serves metrics and who collects, the same way it tells them where dependencies are. Scraping continues while it is away.
- **Asking for either replaces the pods concerned,** like any other change to a service. A spec that asks for neither is compiled exactly as before.

What this does not do:

- **A Prometheus outside the platform cannot reach in.** The usual arrangement is a small collector inside the project that scrapes and forwards: Grafana Alloy, or Prometheus in agent mode with `remote_write`. Pods can make outgoing connections, so it needs nothing more.
- **A full Prometheus inside the project loses its data on restart,** because only databases have volumes.
- **The platform's own numbers** (CPU, memory, restarts, traffic) are not offered at the same port yet.

## Extending the spec

Things like metrics, secrets from a vault or a new database engine are not all the same kind of extension, and there is no general plugin mechanism. There are three kinds, each with its own narrow way in:

| Kind | Examples | How it is added |
|---|---|---|
| Reads the platform | exporters, notices to a chat, cost reports | Through the API and, later, outgoing webhooks. No code runs inside Fyrtal |
| Sends what the platform holds somewhere else | logs to Loki | A key in the spec names a service of the project; supervisors send through the mesh. Built for logs |
| Supplies values when a pod starts | HashiCorp Vault, a cloud's secret store | A secret names its source; the pod's supervisor fetches the value, signing in with the pod's own certificate, so it does not pass through the control plane. Not built |
| Changes what runs | another database engine | A template: image, ports, volume, health check and how the address is made. Not code. Not built |

Rules that hold for all of them:

- **A typed key, not an annotation.** Each extension owns a named key in the spec, such as `metrics`. A key the installation does not know is refused with the reason; nothing is ignored silently, and the plan can say what an extension will do.
- **Off unless asked for.** A spec that does not use an extension is compiled exactly as before, so adding one changes nobody's pods.
- **The operator installs code; customers only configure it.** Code a customer supplies never runs in the control plane or a supervisor.
- **Compiled in first.** An extension is a Rust interface inside the programs. Running one as a separate process, called over mutual TLS, is the later step for extensions someone else writes; WebAssembly modules and dynamic libraries are not planned.

## A terminal in a pod

An owner can open a shell in a running pod from the console and work in it as in any terminal: programs that draw on the whole screen work, Ctrl-C interrupts, and the size follows the window.

Three parties take part, and none of them accepts a connection it did not have before:

1. **The browser asks for a ticket** with an ordinary authorised request. A browser cannot send a token along with a WebSocket, so the WebSocket presents the ticket instead. A ticket works once, for half a minute.
2. **The control plane asks the pod's host,** through the same queue as a request for logs. The agent connects back over its usual mTLS connection, and that connection is switched from HTTP to a plain stream of frames: bytes typed, bytes printed, a change of window size, and how the shell ended. Only the host the pod runs on may join a terminal.
3. **The agent creates a pseudo-terminal** and starts a shell attached to it in the pod's container: `bash` where the image has it, `sh` otherwise. An image without a shell has no terminal; the console says so.

The control plane only copies between the two connections. Each hop waits for the next before reading more, so a program that prints without end cannot fill anyone's memory.

Rules that follow from what a shell can do:

- **Owners only.** Whoever has a shell in a pod can read its secrets from its environment.
- **Opening is recorded, typing is not.** The audit log says who opened a terminal in which pod and when. What was typed and printed is not kept; it would hold passwords.
- **A terminal ends** with the shell, when the person leaves, when the pod is replaced, or after half an hour without typing. At most 32 are open at once.
- **Nothing is left behind.** Ending the program that attached to the container does not end the shell inside it, so every process of a terminal carries a mark in its environment, and the agent ends whatever still carries it: asked first, then made to. A process that clears its environment escapes this.

The console draws the terminal with xterm.js, kept in the control plane's sources at a pinned version by `dev/vendor-xterm.sh` and loaded only when a terminal is opened. The console's content security policy forbids styles written into the page; xterm.js is changed in two places to live within it rather than the policy being loosened, and the script that fetches it fails if those places move.

## Deploying from a pipeline

Fyrtal runs images and does not build them, so a new version arrives the same way every time: something builds an image, pushes it, and tells Fyrtal which image to run.

- **The command line, `fyrtal`,** is a client of the same API as the console. `fyrtal deploy` applies a spec and stays until the deploy has ended; its exit code is the deploy's outcome, so a pipeline is green only when the new version runs. On failure it prints the reason and the last lines of the log of every pod that did not come up. It also plans, shows a project's state and logs, stores secrets from a file, and translates another platform's configuration.
- **The image's tag is a placeholder in the spec:** `image: ghcr.io/acme/web:${GITHUB_SHA}`. The command line fills placeholders from `--set` or the environment before sending, and refuses a spec with one left unfilled, naming its line. What Fyrtal stores and shows is the spec with the values in.
- **The installation hands out the command line itself,** at `/cli/fyrtal-<os>-<arch>` from the directory `FYRTAL_CLI_DIR`, without a token. A pipeline downloads it from the installation it deploys to, so the two always match and nothing is fetched from elsewhere.
- **A token for one project.** An API token can be limited to a single project. A check in front of every route holds such a token to that project's addresses, so a route added later is covered without anyone remembering. It can be a viewer's or a developer's, never an owner's: a pipeline does not open terminals or manage members. Deleting the project deletes its tokens.
- **A GitHub Action** in `action/` wraps the two steps: fetch the command line, deploy.

## Moving in from another platform

Someone who already runs an application elsewhere should not have to write a spec from nothing.

- **Translation.** The control plane turns a `docker-compose.yml`, a Heroku `Procfile` (with `app.json`, if there is one), a `fly.toml` or Kubernetes manifests into a spec. It recognises which of the four a text is. The answer is a draft and nothing else: no project is created and nothing is deployed. It comes with notes on everything that did not carry over, and with the secrets found in the text, which are taken out of the spec.
- **What the translation does.** A PostgreSQL container becomes a managed database. Addresses of other services (`http://api:9000`) are rewritten to the port on the service's own `localhost` and the dependency is added to `uses`. Heroku's `release` process and Fly's release command become jobs that run before each deploy. Dyno and machine sizes become reservations.
- **What it cannot do** is said in a note each time: a volume on a service, a store nobody manages (MySQL, MongoDB), a second port, stopping when idle, building an image. An official Redis image and Heroku's Redis add-on become a Redis database. Scheduled tasks are pointed to `run: schedule` but not written, because none of the first three files holds them.
- **Kubernetes manifests** are read as rendered YAML, several objects in one text: what `helm template` or `kustomize build` prints, or a dump of a namespace. Charts and overlays themselves are not read.
  - A Deployment, StatefulSet, DaemonSet or bare Pod becomes a service; a CronJob a scheduled job; a Job a job, run before every deploy if it was a pre-upgrade hook; a PostgreSQL or Redis workload a managed database, with the size of the volume it claimed.
  - A Service is the name others call a workload by. Addresses that use it, with or without the namespace and `svc.cluster.local`, are rewritten like Compose hostnames; the port a Service listens on is translated to the container's port behind it.
  - An Ingress or HTTPRoute host becomes the service's `host`; a LoadBalancer or NodePort makes it `public`. Routing one hostname to several services by path has no counterpart and is said so.
  - Variables from ConfigMaps are written out, `$(NAME)` filled in; variables from Secrets become secrets, with the decoded value as a hint when the Secret is in the text.
  - A pod here runs one container. Mesh and logging sidecars are dropped as the platform's own work; other sidecars, init containers, files mounted from ConfigMaps and Secrets, and volumes on services are each named in a warning.
  - What describes the cluster (namespaces, RBAC, network policies, autoscalers, cert-manager objects) is listed once and left out. Kinds nobody knows, such as an operator's custom resources, are listed in a warning.
- **Secrets, many at once.** A `.env` file, the output of `heroku config`, or a JSON object is stored whole or not at all, and the pods are replaced once, not once per secret.
- **Switching a hostname over.** For a hostname of the customer's own, the console lists what is left to do, and the control plane asks DNS whether the name points at the installation's edge yet (`FYRTAL_EDGE_HOSTNAME`). A certificate from a public authority can be issued only after DNS points here, so for about a minute after the switch browsers show a warning; validating through DNS instead would close that gap and is not built.
- **Copying the data.** An owner or developer gives the address of another PostgreSQL database, and a job copies everything from it into one of the project's: a dump taken in one transaction, piped straight into a restore, with the client programs of the project's own database version. Owners and grants are left behind; tables that exist under the same name are replaced; an error ends the copy. The address holds a password, so it is kept sealed only while the copy runs, is never printed, and reaches the audit log without its credentials. The other database must be reachable from the internet and not newer than the project's.
- **A database keeps its major version.** A spec that changes PostgreSQL's major version is refused in the plan, because the new version cannot open the old files.

The translation lives in its own crate, `fyrtal-import`, with no access to anything: text in, text out.

## Logs

The supervisor captures stdout and stderr and writes them to rotated files on the host. The UI reads them through the agent on demand. There is no central log store; logs are lost with the host.

### Sending logs on

A project can run its own log store and have every pod's lines sent to it. Nothing is sent unless the spec names where:

```yaml
spec:
  logs:
    loki: loki            # a service of this project
  services:
    loki:
      image: grafana/loki:3.2.1
      port: 3100
```

- **The destination is a service of the project that takes logs the way Loki does.** Every pod's supervisor follows the pod's log file and posts batches to that service's port, through the same mutual TLS tunnels as any connection between services. There is no address to configure and no token: the pod's certificate is the credential, and only pods of the same project and environment are let in.
- **Lines are labelled** with project, environment, service, pod and stream. The stream is `stdout` or `stderr` for the application, and `mesh`, `runtime` or `supervisor` for what the platform says about the pod.
- **The files on disk are the buffer.** While the service cannot be reached, lines wait there and are sent when it is back, in order and once. Only what has rotated away in the meantime is lost, and the pod's log then says so. A problem that lasts is written to the pod's log once a minute, and so is the moment sending works again.
- **A pod is never held up or stopped for it.** Sending follows the file; it is not in the way of a line being written.
- **Switching it on or off replaces no pod.** Where logs go reaches supervisors while pods run, like the addresses of dependencies. Lines a pod wrote before the setting arrived are not sent; a pod started with the setting has its first lines sent too.
- **A job's last lines are sent before its network is taken down,** within three seconds.
- **The plan says** that logs are sent and to which service.

What this does not do:

- **Keep the logs.** A service's disk is lost on restart, and only databases have volumes. Until services can have volumes, a Loki in the project keeps logs only as long as its pod lives, unless it is configured to store them in object storage outside.
- **Send logs outside the platform.** A destination by URL, with a token from the project's secrets, is the planned second form; it shares everything but the connection.
- **Other formats.** Loki's push format is the only one.

## Not in this design yet

- Preview environments and database branches
- AWS import
- Paying by card, tax on invoices, traffic accounting (see `BILLING.md`)
- Agent-facing API and MCP server: planned in [MCP.md](MCP.md), not built
- Multi-host projects and standby replicas
- Secrets fetched from a vault and database engines as templates (see Extending the spec)
- Volumes on services, and with them a log or metrics store that keeps its data
- Logs sent to an address outside the platform
- Point-in-time recovery and verified restores

## Open questions

Accepted for the MVP: the edge runs on the two hosts, so a dead host breaks half of new connections until DNS changes. A floating address or separate edge machines fix this later.
