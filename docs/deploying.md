# Deploying

## What a deploy does

Applying a spec starts a deploy. First comes a plan: what would be created, replaced and removed, on which host, and what the project will then cost a month. A plan changes nothing, and you can ask for one as often as you like.

A deploy then goes through these steps, always in this order:

1. **Databases.** A database whose settings changed is restarted on its volume. This is the only step that interrupts anything, and only for that database's connections, for a moment.
2. **Jobs with `run: beforeDeploy`,** one after another. If one fails or runs past its `timeoutSeconds`, the deploy ends here and the old version keeps serving.
3. **Services,** each after the services it uses. New pods start next to the old ones and get no traffic. Once all of them are healthy, traffic moves to them in one step.
4. **Cleanup.** The old pods are stopped, each with ten seconds to finish what it is doing.

What follows from that:

- **A failed deploy leaves what was serving in place.** Pods it had started are removed. The console says which step failed, and the pod's log usually says why.
- **Failures are noticed early.** An image that cannot be pulled, or a container that exits three times, ends the deploy at once. Otherwise a step gives up after ten minutes.
- **One deploy per project at a time.** A second one is refused while the first runs. A deploy can be cancelled.
- **Changing a secret's value is a deploy of its own,** without the jobs. You do not have to apply the spec again.
- **The host needs room for old and new side by side.** If it has none, the plan says so before anything starts.
- **Use an image tag that changes with every build.** A pod is replaced when something about it changes. A spec that still says `:latest` after you pushed a new image has not changed.

## Going back

Every applied spec is kept as a revision. On a project's Deploys tab, choose an earlier deploy, open its spec in the editor, and apply it. That is a new deploy like any other.

A database is not taken back by this. Its data is put back from a snapshot, separately: see [Databases](databases.md).

## From a terminal

The `fyrtal` program plans and deploys. It is downloaded from your installation (see the [Quickstart](quickstart.md)) and needs two settings:

```
export FYRTAL_URL=https://console.example.com
export FYRTAL_TOKEN=fyt_...
```

| Command | What it does |
|---|---|
| `fyrtal plan [--file fyrtal.yaml]` | Shows what applying the spec would change. Changes nothing |
| `fyrtal deploy [--file fyrtal.yaml]` | Applies the spec and waits for the deploy. Exits with an error if the deploy fails. `--no-wait` returns at once; `--timeout` sets how many seconds to wait |
| `fyrtal status PROJECT` | The project's pods and its latest deploy |
| `fyrtal logs PROJECT SERVICE [-n 100]` | The last lines of a service's pods, or of one pod |
| `fyrtal secrets PROJECT FILE` | Sets many secrets from a `.env` file. `-` reads standard input |
| `fyrtal proxy PROJECT NAME [--port N] [--local N]` | Reaches a service, database or pod on a local port, like `kubectl port-forward` |
| `fyrtal translate FILE --project NAME` | Turns another platform's configuration into a spec. See [Moving in](moving-in.md) |

`plan` and `deploy` take `--set NAME=VALUE` to fill `${NAME}` in the spec.

## From GitHub Actions

The pipeline builds the image and pushes it. The last step applies the spec with the new tag and waits, so the job is green only when the new version runs.

1. In the spec, let the tag be a placeholder:
   ```yaml
   services:
     web:
       image: ghcr.io/acme/web:${GITHUB_SHA}
   ```
2. In the console, make an API token with the role *developer*, limited to the project. Store it in the repository's secrets as `FYRTAL_TOKEN`.
3. If the image is private, put the registry's credentials on the project's Secrets tab, so that Fyrtal can pull it.

```yaml
name: deploy
on:
  push:
    branches: [main]

jobs:
  deploy:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      packages: write
    steps:
      - uses: actions/checkout@v4

      - uses: docker/login-action@v3
        with:
          registry: ghcr.io
          username: ${{ github.actor }}
          password: ${{ secrets.GITHUB_TOKEN }}

      - uses: docker/build-push-action@v6
        with:
          push: true
          tags: ghcr.io/${{ github.repository }}:${{ github.sha }}

      - uses: fyrtal/fyrtal/action@main
        with:
          url: https://console.example.com
          token: ${{ secrets.FYRTAL_TOKEN }}
```

The action's other inputs are `file` (default `fyrtal.yaml`), `set` (values for placeholders, one `NAME=VALUE` per line), `timeout` (seconds, default 1800) and `ca` (for an installation that issues its own certificates).

If the deploy fails, the job fails and prints the reason with the last log lines of every pod that did not come up.

### Without a Dockerfile

An application that ran on Heroku has none. Buildpacks make the same kind of image without one:

```yaml
      - uses: buildpacks/github-actions/setup-pack@v5.8.1
      - run: pack build ghcr.io/${{ github.repository }}:${{ github.sha }} --builder heroku/builder:24 --publish
```

## From any other pipeline

Download the command line from the installation and run `fyrtal deploy`:

```
curl -fsSL "$FYRTAL_URL/cli/fyrtal-linux-amd64" -o fyrtal && chmod +x fyrtal
./fyrtal deploy --file fyrtal.yaml --set TAG="$CI_COMMIT_SHA"
```
