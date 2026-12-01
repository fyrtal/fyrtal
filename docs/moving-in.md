# Moving in from another platform

Fyrtal turns another platform's configuration into a first spec. The result is a draft for you to read: nothing is created or deployed by translating.

| From | Paste |
|---|---|
| Docker Compose | `docker-compose.yml` |
| Heroku | the `Procfile`, and `app.json` if there is one |
| Fly.io | `fly.toml` |
| Kubernetes | rendered manifests: what `helm template` or `kustomize build` prints, or a dump of a namespace |

**In the console:** on the New project page, open "Coming from another platform?", paste or choose the file, and translate. The spec lands in the editor with its plan.

**From a terminal:**

```
fyrtal translate docker-compose.yml --project shop > fyrtal.yaml
```

For Heroku, add `--extra app.json`. Where the source names no image, as on Heroku, give one with `--image ghcr.io/you/app:1.0`.

## What you get

- **The spec,** with comments that say where each part came from and lines marked `FIX` where something needs your attention.
- **Notes** on everything that could not be carried over. Read all of them; a warning means the application will behave differently unless you act.
- **The secrets found in the file,** taken out of the spec. The console offers to store them; their values never appear in the spec.

## What the translation does

- **PostgreSQL and Redis containers become managed databases.** Their own settings, users and volumes are not carried over; Fyrtal makes the password and keeps the data. Existing data is moved separately, with "Copy data in": see [Databases](databases.md).
- **Addresses of other services are rewritten.** `http://api:9000` becomes `http://localhost:9000`, and `api` is added to `uses`. For Kubernetes this covers Service names with and without the namespace.
- **`DATABASE_URL` and `REDIS_URL` that pointed at a container are dropped,** because Fyrtal sets them.
- **Things that run before a release become jobs with `run: beforeDeploy`:** Heroku's `release` process, Fly's release command, a Helm pre-upgrade hook.
- **Kubernetes CronJobs become scheduled jobs,** Ingress hosts become hostnames, ConfigMap values become variables and Secret values become secrets.

## What it cannot do

Each of these is named in a note when it applies:

- **Building.** A service that Compose builds from source gets a placeholder image. Build and push it yourself.
- **Volumes on services.** Only databases keep files.
- **Other stores,** such as MySQL or MongoDB. They become plain services that lose their data on restart.
- **More than one port, or more than one container in a pod.** Sidecars for a service mesh or log shipping are dropped, since the platform does that work; anything else is named for you to place.
- **Files mounted from ConfigMaps or Secrets.**
- **Autoscaling, and routing one hostname to several services by path.**
- **Addresses inside a command line** are pointed out, not rewritten.

## After translating

1. Read the notes and fix what is marked.
2. Set the secrets.
3. Deploy, and test under the installation's hostname.
4. Copy the data in.
5. Switch your hostname over: see [Hostnames](hostnames.md).
