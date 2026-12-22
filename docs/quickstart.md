# Quickstart

You need an account on a Fyrtal installation and a container image in a registry. Fyrtal runs images; it does not build them.

## 1. Write a spec

Save this as `fyrtal.yaml`:

```yaml
apiVersion: fyrtal/v1alpha1
kind: Application
metadata:
  name: hello
spec:
  zone: fsn1                      # ask your installation which zones it has
  services:
    web:
      image: docker.io/library/nginx:1.27
      port: 80
      public: true
```

`port` is where your application listens inside the container. `public: true` gives the service a hostname and a certificate.

## 2. Deploy it

**In the console:** open Projects, choose New project, paste the spec, look at the plan, and apply it.

**From a terminal:** make an API token on the organization's API tokens tab, with the role *developer*, then:

```
export FYRTAL_URL=https://console.example.com
export FYRTAL_TOKEN=fyt_...
fyrtal plan   --file fyrtal.yaml      # what would change, and what it costs
fyrtal deploy --file fyrtal.yaml      # applies it and waits until it runs
```

The `fyrtal` program is downloaded from your installation, so it always matches it:

```
# Linux (amd64; use fyrtal-linux-arm64 on ARM64)
curl -fsSL "$FYRTAL_URL/cli/fyrtal-linux-amd64" -o fyrtal && chmod +x fyrtal

# macOS (Apple Silicon; use fyrtal-darwin-amd64 on Intel)
curl -fsSL "$FYRTAL_URL/cli/fyrtal-darwin-arm64" -o fyrtal && chmod +x fyrtal

# Windows (PowerShell)
Invoke-WebRequest "$env:FYRTAL_URL/cli/fyrtal-windows-amd64.exe" -OutFile fyrtal.exe
```

An installation serves whichever builds were placed in its `FYRTAL_CLI_DIR` (CI builds `fyrtal-linux-amd64`, `fyrtal-darwin-arm64`, `fyrtal-darwin-amd64`, and `fyrtal-windows-amd64.exe`). You can also build it locally on Linux, macOS, or Windows with `cargo install --path crates/fyrtal-cli`.

## 3. Open it

The project's page shows the hostname, such as `web-hello-yourorg.apps.example.com`. The certificate takes a moment the first time.

## 4. Add a database

```yaml
spec:
  zone: fsn1
  services:
    web:
      image: ghcr.io/you/app:1.0
      port: 8080
      public: true
      uses: [main]
  databases:
    main:
      engine: postgres
      storage: 5Gi
```

Because `web` uses `main`, it is started with `DATABASE_URL` set to a complete address, password included. Your application connects to it as it would anywhere.

## 5. Deploy from a pipeline

Build and push the image in your pipeline, then let it apply the spec with the new tag:

```yaml
    web:
      image: ghcr.io/you/app:${GITHUB_SHA}
```

See [Deploying](deploying.md) for a complete workflow.

## Where to go next

- [The spec](spec.md) for everything you can write.
- [What Fyrtal does not do](limits.md) before you put something important on it.
