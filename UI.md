# Fyrtal — interface

Status: draft, decisions as of 2026-11-25.

## Principle

The spec is the single source of truth. Every screen is either a view of the spec and its live state, or an editor that produces a change to the spec. Nothing in the UI changes running infrastructure directly: an edit creates a draft, the draft produces a plan, and an approved plan is applied.

```
edit on the map  ─┐
                  ├─►  draft spec  ─►  plan  ─►  approve  ─►  apply
edit the text    ─┘
```

## Sections

| Section | Contents |
|---|---|
| **Map** | Canvas with a node per resource: services, jobs, databases, public domains. Lines are `uses` bindings and public routes. Each node shows state, image version and replica count. The spec text sits beside the canvas; selecting a node highlights its block. |
| **Node panel** | Opens on click: pods, logs, health check, environment variables; for a database, snapshots and restore. |
| **Volumes** | The project's disks: how full each one is, which host holds it, how many snapshots are kept and how old the newest is, and whether it is still attached to a database. |
| **Deploys** | Revision history. For each revision: the plan (what is created, changed and restarted, and what it costs), the result, and a rollback button. |
| **Audit log** | Who did what and when: a user, a token, or the system itself (failover, certificate renewal). One stream with filters. |
| **Billing** | Monthly cost of the current spec, amount accrued this month, invoices, payment method, alert threshold. |
| **Settings** | Secrets (names only, values are never shown), domains, tokens, members, export and deletion of the project. |

## Operator console

A separate area for the people who run Fyrtal, not visible to customers.

| Screen | Contents |
|---|---|
| **Zones** | Per zone and architecture: hosts by state, capacity total, reserved and free, the largest project that still fits, failover readiness, snapshot replication lag, zone state |
| **Volumes** | Every volume on every host, including detached ones and those whose project was deleted |
| **Hosts** | Metadata, state, whether the host is down and for how long, how full its filesystems are, measured against declared capacity, agent version, the projects placed on the host; actions to cordon and drain |
| **Projects** | All projects across organizations, with their host and zone |

Customers see only a reduced form of zone status when they choose a zone: `open`, `limited` or `full`. Capacity figures are not shown to them.

## The map is an editor

The map can be edited as well as the text. Both edit the same draft.

- **Map edits become spec changes.** Adding a node, drawing a line between a service and a database, or changing a field in the node panel modifies the draft spec. Drawing a line adds an entry to `uses`.
- **The text keeps its formatting and comments.** Map edits are applied to the parsed document in the browser, not by regenerating the file.
- **Node positions are not part of the spec.** They are stored separately, one layout per project shared by the whole team, keyed by resource name. A resource without a saved position is placed automatically.
- **An invalid text draft does not break the map.** The map keeps showing the last valid state and marks the draft as invalid.
- **Live state is drawn on top.** Node colour and badges come from observed state, so the map shows both what is declared and what is running. A draft that differs from the running revision marks the changed nodes.

## Organizations, teams and access

| Object | Meaning |
|---|---|
| **Organization** | Owns projects, members and the billing account |
| **Member** | A user in an organization, with a role |
| **Token** | Belongs to a user or to a project (for CI), carries a role |

Roles:

| Role | Can do |
|---|---|
| **Owner** | Everything, including billing, members and project deletion |
| **Developer** | Edit the spec, approve plans, manage secrets and domains, read logs |
| **Viewer** | Read the map, spec, deploys and logs |

Secret values are write-only for every role: no screen and no API route shows one. An owner can still read a pod's secrets by running a command inside the pod, as anyone could who can run code there; that is why running commands is for owners only and is recorded.

## Audit log

Recorded from the first version of the control plane, because it cannot be reconstructed later. Every mutation goes through one API, and each one writes a record:

- actor: user, token or system;
- action and target;
- revision before and after;
- time and source address.

The screen that displays it can come later than the records.

## What exists

Status, 2026-11-26. The console is built into the control plane and served from its user API; it has no build step and no dependencies.

| Screen | State |
|---|---|
| Sign-in | by email and password, kept across reloads and tabs; signing up where the installation allows it; a pasted API token still works, for one tab. Where the installation sends email: "Forgot password?" sends a link for a new one; a bar under the top bar asks a new person to confirm their address, with a button to send the message again; the link in that message confirms it; an invitation can be sent to an address instead of copied. An account with a second factor is asked for its code as a second step |
| Invitations | an invitation link opens a page that says which organization and role it is for; someone signed in joins with one click, anyone else makes an account there |
| Organization | one page for what belongs to the organization as a whole, in tabs. **Team:** its reservation against its limits; members with their roles, changed in place; invitation links, shown once; a link for a member's new password. **API tokens:** made with a role and, if wanted, limited to one project; shown once. **Volumes:** every volume of the organization's projects. **Billing:** the month so far line by line, what a whole month costs at what is reserved now, credit, what is unpaid, every invoice (each opens in a form to print), and who invoices go to. Where the installation takes cards: the card on file by brand and last digits, adding and removing it, and a button on every open invoice to charge the card or pay on the provider's page. **Audit log:** for owners. With more than one organization, a switch in the top bar |
| Your account | reached from one's own name in the top bar: name, address and whether it is confirmed; changing the password; asking for the account to be deleted, with a table of what that does to each organization (left, closed, or what has to be settled first) and the password asked once more. While a request waits, a bar on every page says when the account goes and offers to keep it. A second factor: a QR code to scan with an authenticator app, a code to confirm, and the recovery codes shown once; switched off with password and code. Where the installation sends email: a switch for being told when something goes wrong |
| Support | for customers: their organization's tickets, a form for a new one (subject, the project it is about, the message), and each ticket as a thread to write in or close. For operators: the tickets of every organization, those waiting for an answer first, with the project's state as it was when the ticket was written. The top bar shows how many tickets wait for the reader's side |
| All organizations | for operators: every organization with its members, projects and reservation, its credit and what it has not paid; its limits to change, credit to give, and a hold on its deploys |
| All invoices | for operators: every invoice; issue a month's invoices at once, record a payment, void an open invoice |
| Projects | list with reservation and monthly cost; new project |
| Coming from another platform | on the new-project page: paste or choose a `docker-compose.yml`, a Heroku `Procfile`, a `fly.toml` or Kubernetes manifests; the translation lands in the editor with its plan, the notes on what did not carry over, and a button that stores the secrets found in the file |
| A secret of several lines | on the Secrets tab, a value can be pasted into a box that keeps its line breaks: a private key, a certificate |
| Secrets, many at once | on the Secrets tab: paste a `.env` file or the output of `heroku config` |
| Switching a hostname over | in the panel of a hostname of one's own: the steps left, the DNS record to create, and whether DNS points here yet, asked on request |
| Cost | a click on the monthly figure opens its breakdown per resource: vCPU, memory and volume for each service and database, the prices behind them, and a total that the lines add up to. `#/projects/<name>/cost` links to it |
| Map | live state per resource, including pods that are starting or draining during a deploy; drag to arrange (saved per project), pan; plan and apply from the spec text. The panel with the editor is resized by dragging its left edge; the width is kept in the browser, and a double click resets it |
| Editing on the map | add a service, a database (PostgreSQL or Redis) or a job (before each deploy, by hand, or on a schedule) from a form; drag from a resource's handle to another to connect them; change a resource's fields or remove it from its panel; select a connection to remove it. Each edit changes the draft's text in place, keeping comments and formatting, and asks for a plan |
| Ports and the way in | each connection shows the port on the service's own `localhost` that leads to the other end; its panel shows the address, the variables the service is given, and a field to change the port. Each public hostname is a node of its own at the left, with a line to its service on port 443; its panel shows the certificate and the path a request takes |
| Usage and traffic | each pod shows vCPU and memory in use; the selected pod shows both against its limits over the last hour, with a warning when it is held back at its CPU ceiling, and its traffic. A pod that was killed for memory says so. Each line of the map shows how much flows along it; its panel adds open connections, new ones per second and failures |
| Logs | a tab of the selected resource's panel: the last 200 lines of the chosen pod, kept up to date, filling the panel. For a job, the log of a run |
| Terminal | a tab of the same panel, for owners: a shell in the chosen pod, in a real terminal. It stays open while other tabs of the panel are looked at, shows why it ended, and reconnects on request. "Expand" gives logs and the terminal the map's place |
| Jobs by the clock | a scheduled job's node says when it is due next and shows how its last run went; its panel shows the schedule, the next time, and its runs with what started each |
| Deploy in progress | above the map: the step the deploy is at, its last event, and a button to cancel; after a failure, what failed |
| Resource details | pods with their state and host, public hostnames with the state of their certificates, the volume. For a job: its runs and a button to run it now; a click on a run opens its log |
| Deploys | every deploy with its reason, duration and outcome, the steps of the selected one with their times, and the spec of its revision, which can be opened in the editor |
| Volumes | per project, and a list of all for operators. For owners, each of a volume's latest snapshots has "Put back to this", confirmed by typing the database's name; the card then says how the restore went |
| Data from elsewhere | in a database's panel: "Copy data in" takes the address of another PostgreSQL database; earlier copies are listed with their outcome, and a click shows a copy's log |
| Secrets | set, list, delete; credentials for image registries |
| Zones | capacity for vCPU, memory and volumes; hosts |
| Hosts | per host: state, hardware, what is reserved, the projects placed there and whether each can be moved; cordon, drain and put back in service. Above them, the load of every edge taken together: connections open against how many may be, new connections and bytes a second, the last ten minutes as two small graphs, and what was turned away and why. Each host that runs an edge shows its own share |
| Audit log | list |

The console has an icon, a description and a picture for link previews. The preview's picture needs the console's hostname to be given a full address.

Not built: an interactive terminal in a pod, graphs longer than an hour, sign-in with email or SSO, members and tokens, billing beyond the cost of the spec, export and deletion of a project, restore of a database, removal of a detached volume.

Editing on the map is text surgery, not regeneration (`ui/specedit.js`, with its own tests). It refuses rather than guesses when the part it would touch uses YAML it does not handle: a resource written on one line, anchors and aliases, tabs, several documents in one file. The message says to edit the text instead.

The look is shadcn/ui's neutral theme with its smallest corner radius and flat, bordered panels without shadows, written as plain CSS under shadcn's own token names (`ui/style.css`): no React, no Tailwind, still no build step. Fyrtal's yellow accent takes the place of shadcn's near-black primary. Navigation is a sidebar at the left: its right edge is dragged to resize it, and a button, a click on that edge or ⌘B folds it down to its icons; on narrow screens it is put away behind a button. A bar above every page holds that button and says where the page is (Projects › shop › Deploys); the browser tab's title says the same. The organization's pages are a row of tabs, as a project's are, and every page starts at the same left edge. The console is light by default; a button at the foot of the sidebar switches to dark, and the choice is kept in the browser.

## Order of building

1. Read-only map with live state, spec text, node panel with logs.
2. Deploys: plan, approve, history, rollback.
3. Secrets, domains, tokens, members.
4. Map editing.
5. Audit log screen.
6. Billing screen: cost of the spec first, invoices and payment later.

Map editing is step 4, not step 1: it depends on the draft and plan flow from step 2, and the text editor already gives full control without it.

## Sign-in

- Email and password, or single sign-on with GitHub or Google.
- Password sign-in brings email delivery with it: address verification and password reset.
- Two-factor authentication is not in the MVP, but the Owner role controls billing and deletion, so it should follow soon after.

## Decided details

- Node positions on the map are shared by everyone in the project.
