# fyrtal-acme

An ACME (RFC 8555) client that obtains public TLS certificates from Let's
Encrypt with the HTTP-01 challenge. The protocol is written by hand on top of
`reqwest` and `ring`. The caller serves the challenge file (the `Solver`
trait), creates the certificate key and the signing request, and stores the
account.

## Tests

```sh
cargo test -p fyrtal-acme
cargo clippy -p fyrtal-acme --all-targets -- -D warnings
```

The unit tests include a small ACME server that runs inside the test process,
so the whole flow is covered without a network.

## Against Pebble

[Pebble](https://github.com/letsencrypt/pebble) is the Let's Encrypt test
server. One test, marked `#[ignore]`, registers an account and orders a
certificate for `test.example.com` twice. Pebble refuses 5% of good nonces on
purpose, so a few runs also exercise the `badNonce` retry.

Pebble's own HTTPS certificate is signed by the "minica" root that ships with
it, at `test/certs/pebble.minica.pem` in the repository and at
`/test/certs/pebble.minica.pem` in the image. It is not the root that signs
the certificates Pebble issues.

With Docker:

```sh
docker run -d --rm --name fyrtal-acme-pebble \
  -e PEBBLE_VA_NOSLEEP=1 -e PEBBLE_VA_ALWAYS_VALID=1 \
  -p 127.0.0.1:14000:14000 ghcr.io/letsencrypt/pebble:latest
docker cp fyrtal-acme-pebble:/test/certs/pebble.minica.pem /tmp/pebble.minica.pem

# Must print the directory; without --cacert it must fail.
curl --cacert /tmp/pebble.minica.pem https://localhost:14000/dir

FYRTAL_ACME_TEST_DIRECTORY=https://localhost:14000/dir \
FYRTAL_ACME_TEST_ROOT=/tmp/pebble.minica.pem \
  cargo test -p fyrtal-acme -- --ignored --nocapture

docker rm -f fyrtal-acme-pebble
```

Without Docker, with Go (this is how the test was last run, with Pebble
v2.10.3, because the image could not be pulled on that machine):

```sh
git clone --depth 1 --branch v2.10.3 https://github.com/letsencrypt/pebble /tmp/pebble
cd /tmp/pebble
# The stock config listens on all interfaces; keep it on this machine.
sed -i.bak 's/0\.0\.0\.0:/127.0.0.1:/' test/config/pebble-config.json
PEBBLE_VA_NOSLEEP=1 PEBBLE_VA_ALWAYS_VALID=1 \
  go run ./cmd/pebble -config test/config/pebble-config.json &

FYRTAL_ACME_TEST_DIRECTORY=https://localhost:14000/dir \
FYRTAL_ACME_TEST_ROOT=/tmp/pebble/test/certs/pebble.minica.pem \
  cargo test -p fyrtal-acme -- --ignored --nocapture   # from the fyrtal workspace

kill %1
```

`PEBBLE_VA_ALWAYS_VALID=1` makes Pebble accept every challenge without
fetching anything, which is why the test's solver can do nothing.
