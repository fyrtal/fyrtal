# Fyrtal — MCP server

Status: implemented (Steps 1–3: stateless HTTP `/mcp`, all 15 tools, `fyrtal://spec-reference` resource, agent tokens `fya_...` with multi-project scoping & audit attribution, human approval queue for destructive changes, and Console connection/approval UI; Step 4 OAuth sign-in remains future work).

## Purpose

An AI agent should be able to do with a Fyrtal project what a developer does in the console: see what runs, find out why something fails, change the spec, deploy, and check the result. The Model Context Protocol (MCP) is how agents such as Claude Code and Cursor are given tools, so Fyrtal offers its API as an MCP server.

The same principle holds as in the console: the spec is the single source of truth. An agent changes infrastructure only by producing a new spec, which is planned and then applied. There is no tool that edits a running pod.

```
read state ─► write a spec ─► plan ─► apply ─► wait for the deploy ─► read state
                                                      │
                                                      └─ failed: read the step and the log, fix the spec
```

## Decisions

| Decision | Choice | Why |
|---|---|---|
| Where it runs | Inside the control plane, at `/mcp` on the same listeners as the API | Nothing more to install; the same tokens, roles and audit log apply |
| Transport | MCP over HTTP: one JSON-RPC request per `POST`, answered with plain JSON | Every tool is a question and an answer; no streaming or server-initiated messages are needed |
| State | None. No sessions; each request stands alone | A restart of the control plane loses nothing, and a client needs no reconnect logic |
| Sign-in | The API token, in the `Authorization: Bearer` header | Clients that take a header work today. OAuth, which hosted clients need, comes last |
| Implementation | Hand-written JSON-RPC over the existing handlers, unless the `rmcp` crate proves a better fit when work starts | Four methods are needed; the surface is small |
| Shape of the tools | One tool per thing an agent wants to do, not one per API route | Fewer, larger tools with complete answers cost an agent fewer steps and fewer mistakes |

The protocol revision to implement is the current one when work starts; it must be read from the specification then, not assumed from this document.

## What the server answers

| Method | Answer |
|---|---|
| `initialize` | Server name and version, the protocol revision, and that it offers tools and resources |
| `tools/list` | The tools the token's role may call. A tool the role may not call is not listed |
| `tools/call` | The tool's result, or an error an agent can act on |
| `resources/list`, `resources/read` | The spec reference (below) |

Notifications from the client are accepted and ignored. Anything else is answered with "method not found".

## Tools

Every tool that concerns a project takes `project`. Roles are the existing ones: viewer, developer, owner.

### Reading

| Tool | Returns | Role |
|---|---|---|
| `list_projects` | Each project's name, state, host, reservation and monthly cost | viewer |
| `get_project` | Resources with their kind, image and state; pods with phase, health, restarts and the reason the last one ended; connections with the `localhost` port and the variables each service is given; public hostnames with the state of their certificates; the deploy in progress, if any | viewer |
| `get_spec` | The current spec's text and its revision number | viewer |
| `get_logs` | The last lines of one pod, or of every pod of a service, or of a job's run. Arguments: `lines` (default 100, at most 1000), `contains` (keep only lines with this text) | viewer |
| `get_usage` | For a pod: vCPU and memory in use against its limits, time held back at the CPU ceiling, traffic per connection | viewer |
| `list_deploys` | Recent deploys with reason, outcome and duration | viewer |
| `get_deploy` | One deploy's steps with their times and, if it failed, what failed | viewer |
| `list_secrets` | Names only. Values are never returned | viewer |

### Changing

| Tool | Does | Role |
|---|---|---|
| `plan_spec` | Takes a spec's text. Returns what would change, the change in cost, and warnings. Changes nothing | developer |
| `apply_spec` | Takes a spec's text and `based_on`, the revision the agent read. Applies it and starts a deploy. Refused if the current revision is no longer `based_on`, so an agent cannot overwrite a change it has not seen | developer |
| `wait_for_deploy` | Waits up to 50 seconds for the project's deploy to end. Returns its state; on failure, the step that failed and the last lines of the failing pod's log. Still running after 50 seconds is a normal answer; the agent calls again | viewer |
| `cancel_deploy` | Cancels the deploy in progress | developer |
| `run_job` | Starts a job by hand; returns the run to wait for and read the log of | developer |
| `set_secret` | Sets a secret's value. A change redeploys the project, as it does from the console | developer |
| `run_command` | Runs one command in a pod, without input, for up to 30 seconds, and returns what it printed | owner |

### Not offered

- **The interactive terminal.** It is for people. `run_command` covers what an agent needs.
- **Deleting a project.** Done by a person in the console.
- **Hosts:** cordon, drain, zones. These are an operator's tools, not a project's.
- **Registry credentials.** Set once by a person; an agent has no reason to hold a registry password.

## The spec reference

One resource, `fyrtal://spec-reference`: every field of the spec with its meaning and default, the rules that `plan_spec` enforces, and one complete example with a public service, a worker, a job that runs before each deploy and a database. It is generated from the same definitions the control plane validates with, so it cannot describe a field that does not exist.

`plan_spec`'s errors name the field and say what is allowed there, so an agent that has not read the reference can still correct itself.

## Answers

- **Text an agent reads, not the API's raw JSON.** Each result is compact structured data with the fields named as in the spec, without ids and timestamps the agent cannot use.
- **Bounded.** Logs and command output are cut at a stated size, and the answer says when it was cut.
- **Errors say what to do next.** "The spec is at revision 14, not 12; read it again with get_spec" rather than "conflict".
- **Output from pods is data.** Logs and command output are returned in a field of their own and never mixed into the server's own wording. A log line can contain anything, including text written to mislead an agent; the server cannot prevent that, but it does not lend such text its own voice.

## Safety

### What holds from the first version

- **Roles apply as in the API.** The MCP server calls the same handlers; it has no access of its own.
- **Everything is in the audit log,** through the same path as the console, with the token's name.
- **Secrets stay write-only.** No tool returns a value.
- **One deploy per project at a time,** as everywhere else.

### Agent tokens

A token can already be limited to one project and is then never an owner's (built for pipelines; see "Deploying from a pipeline" in `ARCHITECTURE.md`). For agents this needs two more things, the mark and several projects:

- **limited to named projects;** anything else answers as if it did not exist;
- **marked as an agent's,** with the person who created it, so the audit log reads "agent *name*, created by *person*";
- **never an owner.** An agent token is a viewer or a developer. `run_command` therefore needs a person's owner token, used knowingly.

Until agent tokens exist, an agent works with an ordinary token and reaches the whole organisation. That is acceptable for trying the server out and not for anything else.

### Changes that lose data need a person

A plan that removes a database or its volume, or replaces a database's engine version, is not applied on an agent token's word. `apply_spec` answers that the change waits for approval and returns a link to the console, where a person sees the plan and approves or rejects it. `wait_for_deploy` reports "waiting for approval" until then.

This applies to agent tokens only. A person using an ordinary token through MCP is treated as that person.

### What remains a risk

- **`run_command` can read a pod's secrets,** as the terminal can. It is for owners only and each command is recorded.
- **An agent with a developer token can deploy any image the project's registry credentials reach.** That is what deploying means; the plan and the audit log are the record of it.
- **A misled agent can still do everything its token allows.** Limiting the token is the defence, not anything in the tools.

## Connecting a client

A client is given the address and a token. For Claude Code:

```
claude mcp add --transport http fyrtal https://console.example.com/mcp \
  --header "Authorization: Bearer <token>"
```

The console gets a small page that shows this line with the installation's own address and a button to create a token for it.

## Order of work

| Step | Contents | Useful for |
|---|---|---|
| 1 | The transport, the reading tools, `plan_spec`, the spec reference | "Why is my service failing?" and "What would this change cost?" |
| 2 | `apply_spec`, `wait_for_deploy`, `cancel_deploy`, `run_job`, `set_secret`, `run_command` | The whole loop: an agent deploys and fixes what it deployed |
| 3 | Agent tokens, approval of changes that lose data, the console page for connecting | Letting an agent near a project that matters |
| 4 | OAuth sign-in | Hosted clients that cannot be given a header |

Each step adds to a scenario, `dev/try-mcp.sh`, that speaks JSON-RPC to a local installation and checks every tool, every refusal by role, and the bounds on output. Each step is also tried by hand with a real agent against the demo. The test of step 2 is one request: starting from an empty project, deploy a service with a database, break it, and have the agent find and fix the cause.

## Open questions

- **Should `apply_spec` accept a change instead of a whole spec?** A whole spec is simple and matches the console. For a large spec a small edit costs many tokens. A second tool that takes "set this field of this resource" could reuse the console's in-place editing. Not in the first version; decide after watching agents work.
- **Should a project's log be searchable beyond the last 1000 lines?** Logs live on the host and are read on demand. An agent diagnosing something that happened an hour ago may need more. This is a question about logs in general, not about MCP.
- **Rate limits.** An agent in a loop can call `get_logs` far more often than a person clicks. Each call reaches the pod's host. A limit per token is likely needed; the number should come from measurement.
