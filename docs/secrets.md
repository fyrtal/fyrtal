# Secrets

A secret is a named value that reaches your pods as an environment variable and is never shown again once set.

## Using one

1. List its name in the spec:
   ```yaml
   spec:
     secrets: [SESSION_KEY, STRIPE_API_KEY]
   ```
2. Give it a value on the project's Secrets tab.

Every pod of the project, jobs included, is started with those variables. Database pods are not: they get only their own password.

- **A deploy is refused while a listed secret has no value.** Nothing changes until every one is set.
- **A name is either a secret or a plain variable,** not both. A name in `spec.secrets` cannot also appear in a service's `env`.
- **Names** are letters, digits and `_`, not starting with a digit.

## Changing one

Setting a new value replaces the project's pods at once, the way a deploy does, so that they all run with the new value. You do not apply the spec again.

A secret that the spec lists cannot be deleted. Take it out of the spec first.

## Many at once

On the Secrets tab, paste a `.env` file or the output of `heroku config`. All of them are stored or none, and the pods are replaced once. From a terminal:

```
fyrtal secrets shop .env
heroku config -a shop | fyrtal secrets shop -
```

## Several lines

A private key or a certificate keeps its line breaks: choose "Several lines, such as a key" and paste it.

## Images from a private registry

Fyrtal pulls images with credentials you give it. On the Secrets tab, under registries, enter the registry's name (such as `ghcr.io`), a user name and a password or token. They are used only to pull this project's images.

## What is protected, and what is not

- A value can be written and replaced, never read back. No screen and no API call returns it.
- It is stored encrypted, with a key of the project's own, and travels only to the machine that runs the project.
- The audit log records that a secret changed, never its value.
- Inside a running container the value is an ordinary environment variable. Anyone who can open a terminal in the pod can read it; in the console that is owners only.

## Addresses that Fyrtal sets

`DATABASE_URL`, `REDIS_URL` and `<NAME>_URL` for a database are made by Fyrtal and contain the database's password. You do not set them, and they do not appear in `spec.secrets`. If your application needs the address under another name, read it from these.
