# Deploy to Fyrtal from GitHub Actions

Fyrtal runs images and does not build them. A pipeline builds the image, pushes it to a registry, and then tells Fyrtal which image to run. This action is that last step: it applies the spec in the repository and waits for the deploy, so the job is green only when the new version is running.

## What you need

1. **A spec in the repository,** `fyrtal.yaml` by default, with a placeholder where the image's tag goes:

   ```yaml
   services:
     web:
       image: ghcr.io/acme/web:${GITHUB_SHA}
   ```

2. **A token that may deploy the project.** On the console's Team page, make an API token with the role *developer* and limit it to the project. Store it in the repository's secrets as `FYRTAL_TOKEN`.

3. **If the image is private,** credentials for its registry on the project's Secrets tab, so that Fyrtal can pull it.

## A workflow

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

      # Wherever this repository is published; the action lives in its `action` directory.
      - uses: OWNER/fyrtal/action@main
        with:
          url: https://console.example.com
          token: ${{ secrets.FYRTAL_TOKEN }}
```

`${GITHUB_SHA}` in the spec is filled in from the job's environment. Other placeholders are given with `set`, one `NAME=VALUE` per line.

## No Dockerfile?

An application that ran on Heroku has none. Buildpacks produce the same kind of image Heroku did, without one:

```yaml
      - uses: buildpacks/github-actions/setup-pack@v5.8.1
      - run: pack build ghcr.io/${{ github.repository }}:${{ github.sha }} --builder heroku/builder:24 --publish
```

## What the job prints

Each step of the deploy as it happens, then the pods and the public addresses. If the deploy fails, the job fails, and prints the reason together with the last lines of the log of every pod that did not come up.

## Other pipelines

The action is two shell steps around the `fyrtal` command line, which every installation serves at `/cli/fyrtal-<os>-<arch>`. Anywhere else:

```sh
curl -fsSL "$FYRTAL_URL/cli/fyrtal-linux-amd64" -o fyrtal && chmod +x fyrtal
FYRTAL_TOKEN=... ./fyrtal deploy --file fyrtal.yaml --set TAG="$CI_COMMIT_SHA"
```
