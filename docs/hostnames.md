# Hostnames

A service is reachable from the internet when the spec gives it a hostname. There are two ways, and a service can have both.

## A hostname of the installation

```yaml
services:
  web:
    image: ghcr.io/acme/web:1.0
    port: 8080
    public: true
```

The service gets `<service>-<project>-<organization>` under the installation's domain, for example `web-shop-acme.apps.example.com`. Nothing else has to be set up: the name already points at the installation, and the certificate is issued by itself.

## A hostname of your own

```yaml
    host: shop.example.com
```

1. Apply the spec. The project's page now shows the hostname with the steps that are left.
2. At your DNS provider, create the record the console names: a CNAME from your hostname to the installation's edge. For a domain's bare name, which cannot be a CNAME, use the addresses the installation gives you.
3. Back in the console, the hostname's panel has a button that checks whether DNS points here yet. Once it does, the certificate is issued and the hostname works.

A hostname must be lower case and can be used by one service only.

## Moving a hostname from somewhere else

A hostname that is live elsewhere keeps working there until its DNS record changes. So:

1. Deploy with `public: true` as well, and test under the installation's hostname.
2. Add `host:` and apply. Nothing changes for visitors yet.
3. Change the DNS record. Visitors move over as their resolvers pick up the change; lower the record's lifetime beforehand if you want that to be quick.

The certificate can be issued **before** switching live DNS when your installation has ACME DNS-01 enabled (`FYRTAL_ACME_DNS_ZONE`): add the `_acme-challenge.<hostname>` CNAME record shown in the console, wait for the certificate to issue with zero downtime, and then switch your main DNS record. Without DNS-01, HTTP-01 issues the certificate once DNS points here (causing a brief warning during cutover).

## Wildcard hostnames

When ACME DNS-01 is enabled, a service can declare a single-label wildcard hostname:

```yaml
    host: "*.example.com"
```

Create the `_acme-challenge.example.com` CNAME record shown in the console so Fyrtal can answer DNS-01 challenges automatically. Wildcard routes match any single subdomain (such as `app.example.com`), while exact hostnames take precedence.

## What a hostname gets you

- **HTTPS on port 443 (HTTP/1.1, HTTP/2, and HTTP/3),** with post-quantum-first TLS (`X25519MLKEM768` / `SECP256R1MLKEM768` with automatic classical fallback) and a certificate that is renewed by itself. Port 80 answers only to redirect to HTTPS.
- **WebSockets** work.
- **Requests are spread** over the service's healthy pods.
- **The visitor's address** is passed to your application in the usual forwarding headers.

## What it does not

- **No other ports and no plain TCP.** A database is never public.
- **No multi-level wildcards** (only single-label `*.example.com`, which requires ACME DNS-01).
