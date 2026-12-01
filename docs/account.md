# People and access

## Organizations and roles

Projects belong to an organization, and people belong to organizations, each with a role:

| Role | May |
|---|---|
| viewer | read everything: projects, logs, usage, billing |
| developer | also plan and deploy, set secrets, start jobs |
| owner | also invite and remove people, change roles, open terminals, put a database back, manage billing |

A person can belong to several organizations and switches between them in the top bar. An organization always has at least one owner. Anyone can leave an organization, except its last owner.

### Narrower roles per environment

On the Team tab an owner can narrow a member's role in named environments: `production=viewer, preview=none`. The member keeps their role everywhere else; a limit never raises a role. With `none` the environment's projects are not even listed for them. Opening a terminal, running a command in a pod, restoring a volume and deleting need an owner's role in the environment; `fyrtal proxy` needs a developer's. An API token is held to the limits of whoever made it.

## Signing in through Google, Microsoft or GitHub

Where the operator has set it up, the sign-in page has a button per provider. Only an address the provider has verified counts, and it finds your account by that address the first time, by the provider's own id for you after that.

Owners set up the rest under Organization → Single sign-on:

- **Domains.** Whoever signs in with a verified address in one of them joins the organization as a viewer or developer, as the owners chose, and gets an account if they have none. You can claim the domain of your own address; a domain belongs to one organization.
- **Require it.** Then sessions opened with a password no longer count in the organization; API tokens keep working. Sign in through a provider yourself before you switch it on.

Signing in through a provider does not ask for your authenticator app's code: the provider's own second factor stands in for it.

### Your company's own provider

An owner can connect any OpenID Connect provider: Okta, Auth0, Keycloak, JumpCloud, Google Workspace through its own client, or your own Entra ID tenant.

1. Claim your domain under Organization → Single sign-on (from an account whose address is in it; public mail services such as gmail.com cannot be claimed).
2. At the provider, register a web application with the redirect address shown on that page (`<console>/v1/auth/oidc/callback`) and the scopes `openid email profile`.
3. Under "Your own provider", enter the issuer (for Entra ID, `https://login.microsoftonline.com/<tenant id>/v2.0`), the client id and the client secret. Fyrtal reads the provider's discovery document straight away and says if something is wrong.

People then choose "Sign in with your company's SSO" and type their address. Its domain leads to your provider; whoever it vouches for joins with the role you chose, getting an account if they have none.

- **Your provider vouches only for your claimed domains,** and a session it opens counts **in your organization only**, not in other organizations the person belongs to.
- The ID token's signature is checked against the keys your provider publishes, along with its issuer, audience, expiry and nonce.
- With "through a provider only", your own provider counts as one: password sessions stop counting in your organization.
- The secret is stored sealed and never shown again; leave the field empty when changing the rest.

## Inviting people

On the Team tab an owner invites someone with a role. Where the installation sends email, the invitation goes to an address; otherwise it is a link to hand over. It works once, for a week. Whoever opens it joins with the account they have, or makes one.

## API tokens

A program signs in with a token: a pipeline, a script, the `fyrtal` command line. Make one on the API tokens tab.

- **Give it the least it needs.** A token has a role, and it can be limited to one project. A pipeline that deploys one project needs a *developer* token limited to it.
- **It is shown once.** Fyrtal keeps a fingerprint, not the token. If you lose it, revoke it and make another.
- **A token for one project cannot be an owner's.** A pipeline does not open terminals or manage people.
- A token is used as `Authorization: Bearer <token>`, or as `FYRTAL_TOKEN` for the command line.

## Your password

Change it on your account page, reached from your name in the top bar. Changing it signs out your other sessions.

A forgotten password: where the installation sends email, "Forgot password?" on the sign-in page sends a link. Otherwise an owner of your organization makes a link for you on the Team tab.

Five wrong passwords in a row pause sign-in for that address for five minutes.

## A second factor

On your account page, "Add a second factor" makes signing in need a code from an authenticator app besides the password.

1. Enter your password.
2. Scan the QR code with the app, such as Aegis, Google Authenticator or 1Password. If you cannot scan it, type the text shown below it into the app.
3. Enter the code the app shows. The second factor is now on.
4. **Keep the eight recovery codes.** They are shown once. Each lets you in once without your device.

From then on sign-in asks for the code after the password. A recovery code is entered in the same field.

- Switching it on signs out your other sessions.
- Switching it off needs your password and a code.
- API tokens are not affected. A program has no second factor.
- If you lose the device and the recovery codes, the people who run the installation can switch it off for you. Ask them through whatever way you can prove who you are.

## Being told when something goes wrong

Where the installation sends email, you are told about four things in your organizations:

| What | Who is told |
|---|---|
| A deploy failed | whoever started it; the owners, if a program did |
| A job that ran by the clock or by hand failed | owners and developers |
| A service's container stopped and was started again | owners and developers |
| The month passed the budget an owner set | owners |

- **Not more than once in a while for the same thing.** A service that keeps restarting is reported once in six hours, a failing job once an hour, a project's failed deploys once in five minutes, a passed budget once a month.
- Each message says what happened and links to where it shows.
- To stop them, clear "Email me when something goes wrong in my organizations" on your account page. That is all or none.
- A fifth: **a service answers with errors**, when 5% or more of its public requests get a 5xx answer at half a request a second or more. Owners and developers, once an hour.

### In Slack, or anywhere

Under Organization → Alerts an owner adds hooks; every notice goes to each of them as well, whether or not the installation sends email.

- **Slack:** the address of an incoming webhook for the channel.
- **Webhook:** any HTTPS address. It is sent `{"event", "key", "subject", "text", "link"}` as JSON, with `X-Fyrtal-Signature: sha256=<HMAC-SHA256 of the body>`, made with a secret shown once when the hook is added. Check it before you believe the message.

"Send a test" posts one at once and shows what the other side said. An address in a private network is refused.

## The audit log

Owners see who did what in the organization: deploys, changed secrets (never their values), people invited and removed, tokens made and revoked, terminals opened.

## Deleting your account

On your account page, "Ask to delete" starts a wait of seven days. Until then you can sign in and keep the account; a bar on every page reminds you. After that the account is deleted and cannot be brought back.

- You leave every organization.
- An organization you were the only member of is closed. Its invoices and audit log are kept, as accounting requires.
- It is refused while such an organization still has projects or an unpaid invoice, or while you are the only owner among several members. The page says what stands in the way.
- The audit log keeps the address of whoever acted, including yours.
