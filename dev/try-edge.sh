#!/usr/bin/env bash
# Public traffic: from a browser to a pod, encrypted once.
#
# The edge reads the server name and passes the connection on untouched; the
# pod's supervisor holds the certificate. The first half uses certificates
# from the installation's own authority. The second half restarts the control
# plane with an ACME server (Pebble, the Let's Encrypt test server), which
# checks each hostname over HTTP before it issues anything.
#
# Usage: dev/try-edge.sh          run and clean up
#        KEEP=1 dev/try-edge.sh   leave the containers running afterwards
set -uo pipefail
source "$(dirname "$0")/lib.sh"
pebble="$stack-pebble"
cleanup_all() { [ "${KEEP:-0}" = 1 ] || docker rm -f "$pebble" >/dev/null 2>&1; cleanup; }
trap cleanup_all EXIT
CONTROL_ENV=(-e FYRTAL_APPS_DOMAIN=apps.test)
start_stack

pods=/var/lib/fyrtal/pods
project() { body_of "$(api GET /v1/projects/site)"; }
spec() {  # spec VERSION CUSTOM-HOSTNAME -> writes /out/edge-site.yaml
  sed "s|VERSION|$1|; s|CUSTOM_HOST|$2|" "$root/dev/specs/edge-site.yaml" > "$out/edge-site.yaml"
}
apply() { api PUT "/v1/projects/site/spec${1-}" "$OWNER" /out/edge-site.yaml; }
certificate_of() { project | json "[(h['certificate'], h['issuer']) for h in d['hostnames'] if h['hostname']=='$1']"; }
# browse HOSTNAME CA-FILE [PATH]: an HTTPS request through this host's edge, as a browser would make it.
browse() { on_host "curl -s -m 5 --cacert $2 --resolve '$1:443:[::1]' 'https://$1${3-/index.html}'"; }
ca=/tmp/own-ca.pem

wait_until "host-a is registered" "any(h['seen'] for z in d['zones'] for h in z['hosts'])" /v1/zones || finish

echo "==> 1. a service with two public hostnames"
spec v1 www.shop.test
r="$(apply '?dry_run=true')"
check "the plan lists every hostname: the customer's own and a default one per public service" \
  test "$(body_of "$r" | json "sorted(d['plan']['hostnames'])")" = "['echo-site.apps.test', 'web-site.apps.test', 'www.shop.test']"
check "the deploy is accepted"          test "$(status_of "$(apply)")" = 200
settled site
wait_until "every hostname has a certificate" \
  "sorted(h['certificate'] for h in d['hostnames'])==['issued', 'issued', 'issued']" /v1/projects/site
check "issued by the installation's own authority, and said so" \
  test "$(certificate_of www.shop.test)" = "[('issued', 'own')]"
on_host "curl -sf -m 10 http://$control:7000/v1/public-ca -o $ca"
wait_on_host "the edge has a route for each hostname" \
  "grep -q 'www.shop.test' /var/lib/fyrtal/edge/routes.json && grep -q 'web-site.apps.test' /var/lib/fyrtal/edge/routes.json"
wait_on_host "the site answers over HTTPS under the customer's hostname" "curl -sf -m 5 --cacert $ca --resolve 'www.shop.test:443:[::1]' https://www.shop.test/index.html | grep -q '^site v1 '"
check "and under the default hostname"  grep -q '^site v1 ' <<<"$(browse web-site.apps.test $ca)"
seen="$(for _ in 1 2 3 4 5 6; do browse www.shop.test $ca; done | sort -u | wc -l | tr -d ' ')"
check "both pods serve it"              test "$seen" = 2

echo "==> 2. what the edge and the pod refuse"
check_fails "the certificate is not accepted without the installation's authority" \
  on_host "curl -sf -m 5 --resolve 'www.shop.test:443:[::1]' https://www.shop.test/index.html"
check_fails "a hostname nobody declared gets no connection" \
  on_host "curl -sf -m 5 -k --resolve 'other.shop.test:443:[::1]' https://other.shop.test/index.html"
check "plain HTTP is sent to HTTPS, path kept" \
  test "$(on_host "curl -s -m 5 -o /dev/null -w '%{http_code} %{redirect_url}' --resolve 'www.shop.test:80:[::1]' 'http://www.shop.test/a/b?c=1'")" = "308 https://www.shop.test/a/b?c=1"
web_service="$(project | json "[p['service_address'] for p in d['pods'] if p['service']=='web'][0]")"
check_fails "the pod's public port refuses a connection that did not come through an edge" \
  on_host "curl -sf -m 5 -k --resolve 'www.shop.test:8443:[$web_service]' https://www.shop.test:8443/index.html"
pod="$(project | json "[p['id'] for p in d['pods'] if p['service']=='web'][0]")"
# A header as an edge writes it, for a caller at 2001:db8::bad, but without an edge's signature.
forged='\r\n\r\n\0\r\nQUIT\n\x21\x21\0\x24\x20\x01\x0d\xb8\0\0\0\0\0\0\0\0\0\0\x0b\xad\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x01\xc8\x38\x20\xfb'
check "nor one that brings a header no edge signed: it is closed at once" \
  on_host "exec 3<>/dev/tcp/$web_service/8443 && printf '$forged' >&3 && timeout 4 cat <&3 | wc -c | grep -qx 0"
check "the edge's key is with the pod, readable by the owner only" on_host "[ \"\$(stat -c %a $pods/$pod/edge.key)\" = 600 ] && [ \"\$(stat -c %a /var/lib/fyrtal/edge/routes.json)\" = 600 ]"

echo "==> 2b. the application is told who calls"
heard() { on_host "curl -s -m 5 --cacert $ca --resolve 'echo-site.apps.test:443:[::1]' $1 https://echo-site.apps.test/who"; }
wait_on_host "the echo service answers" "curl -sf -m 5 --cacert $ca --resolve 'echo-site.apps.test:443:[::1]' https://echo-site.apps.test/who | grep -qi '^GET /who'"
check "a request reaches it with the caller's address"   grep -qix 'x-forwarded-for: ::1' <<<"$(heard '')"
check "and with the protocol the caller used"            grep -qix 'x-forwarded-proto: https' <<<"$(heard '')"
check "the hostname asked for is passed on unchanged"    grep -qix 'host: echo-site.apps.test' <<<"$(heard '')"
claimed="$(heard "-H 'X-Forwarded-For: 10.9.9.9' -H 'X-Real-IP: 10.9.9.9' -H 'Forwarded: for=10.9.9.9'")"
check "an address the caller claims for itself does not reach the application" test "$(grep -c '10.9.9.9' <<<"$claimed")" = 0
check "the real one does"                                grep -qix 'x-real-ip: ::1' <<<"$claimed"
check "every request of one connection is told, not only the first" \
  test "$(on_host "curl -s -m 8 --cacert $ca --resolve 'echo-site.apps.test:443:[::1]' https://echo-site.apps.test/one https://echo-site.apps.test/two -w '%{num_connects}\n'" | grep -ci 'x-forwarded-for: ::1\|^0$')" = 3

check "the edge holds no certificate and no key" \
  on_host "! grep -rqs 'PRIVATE KEY\\|BEGIN CERTIFICATE' /var/lib/fyrtal/edge"
check "the key is with the pod, readable by the owner only" on_host "[ \"\$(stat -c %a $pods/$pod/public.json)\" = 600 ] && grep -q 'PRIVATE KEY' $pods/$pod/public.json"
check_fails "the key is not in the agent's copy on disk in the clear" on_host "grep -q 'PRIVATE KEY' /var/lib/fyrtal/desired.json"

echo "==> 3. a new version without a failed request from outside"
# A browser asking four times a second for the length of the deploy.
docker exec -d "$host" bash -c "while true; do curl -s -m 4 --cacert $ca --resolve 'www.shop.test:443:[::1]' https://www.shop.test/index.html || echo FAILED; sleep 0.25; done > /tmp/browser.log 2>&1"
sleep 2
spec v2 www.shop.test
check "the deploy is accepted"          test "$(status_of "$(apply)")" = 200
settled site
check "the deploy succeeded"            test "$(project | json "d['deploy']['state']")" = done
wait_until "the old pods are gone" "len(d['pods'])==3 and all(p['state']=='active' for p in d['pods'])" /v1/projects/site
sleep 3
on_host 'pkill -f "browser.log" ; pkill -f "while true; do curl"' >/dev/null 2>&1
check "the browser saw version 1"       test "$(on_host "grep -c '^site v1 ' /tmp/browser.log")" -ge 4
check "the browser sees version 2"      test "$(on_host "grep -c '^site v2 ' /tmp/browser.log")" -ge 4
check "not one request failed"          test "$(on_host "grep -vc '^site v[12] ' /tmp/browser.log")" = 0

echo "==> 4. a hostname belongs to one project"
sed 's|name: site|name: copycat|' "$out/edge-site.yaml" > "$out/edge-copycat.yaml"
r="$(api PUT /v1/projects/copycat/spec "$OWNER" /out/edge-copycat.yaml)"
check "another project cannot take it"  test "$(status_of "$r")" = 409
check "and is told why"                 grep -q 'hostname www.shop.test already belongs to another project' <<<"$(body_of "$r")"

echo "==> 5. certificates from a certificate authority that checks the hostname"
docker rm -f "$pebble" >/dev/null 2>&1
docker build -q -t fyrtal-dev-pebble "$root/dev/pebble" >/dev/null
docker run -d --name "$pebble" --network "$net" --network-alias pebble -e PEBBLE_VA_NOSLEEP=1 fyrtal-dev-pebble >/dev/null
docker cp "$pebble":/test/certs/pebble.minica.pem "$out/pebble.minica.pem"
# The control plane starts again, now with an ACME directory and a hostname for its console.
docker rm -f "$control" >/dev/null
console="$control.$net"
CONTROL_ENV=(-e FYRTAL_APPS_DOMAIN=apps.test -e FYRTAL_ACME_DIRECTORY=https://pebble:14000/dir
             -e FYRTAL_ACME_ROOT=/out/pebble.minica.pem -e FYRTAL_CONSOLE_HOSTNAME="$console")
start_control
wait_for_control
# The root that signs what this authority issues, as a browser would have it built in.
issued_root=/tmp/acme-root.pem
wait_on_host "the test authority is up" "curl -sf -m 5 --cacert /out/pebble.minica.pem https://pebble:15000/roots/0 -o $issued_root"

# A hostname the authority can really reach: this host, by its name on the network.
public_name="$host.$net"
spec v3 "$public_name"
check "the deploy with the new hostname is accepted" test "$(status_of "$(apply)")" = 200
settled site
wait_until "the authority issued a certificate for it" \
  "[(h['certificate'], h['issuer']) for h in d['hostnames'] if h['hostname']=='$public_name']==[('issued', 'acme')]" /v1/projects/site
# Read in full first: with pipefail, a search that stops early would fail the pipeline.
asked() { local log; log="$(docker logs "$pebble" 2>&1)"; grep -q "validate w/ HTTP: http://$public_name:80/.well-known/acme-challenge/" <<<"$log"; }
check "the authority asked this host's edge for the proof" asked
wait_on_host "the site answers under a certificate from that authority" \
  "curl -sf -m 5 --cacert $issued_root --resolve '$public_name:443:[::1]' https://$public_name/index.html | grep -q '^site v3 '"
check_fails "the installation's own authority does not vouch for it" browse "$public_name" $ca
# The console's own certificate is ordered right after, and its proof passes through the same table.
wait_on_host "the proofs are taken away afterwards" "! grep -q '\"challenges\":{\"' /var/lib/fyrtal/edge/routes.json"
check "the old hostname is gone from the edge" on_host "! grep -q 'www.shop.test' /var/lib/fyrtal/edge/routes.json"
check "the default hostname keeps the certificate it had; it is not due for renewal" \
  test "$(certificate_of web-site.apps.test)" = "[('issued', 'own')]"

echo "==> 6. the console over HTTPS"
wait_on_host "the console answers over HTTPS with a certificate for its hostname" \
  "curl -sf -m 5 --cacert $issued_root https://$console/healthz | grep -q ok"
check "the API works there with a token" \
  test "$(on_host "curl -s -m 5 -o /dev/null -w '%{http_code}' --cacert $issued_root -H 'Authorization: Bearer $OWNER' https://$console/v1/me")" = 200
check "plain HTTP on port 80 is sent to HTTPS" \
  test "$(on_host "curl -s -m 5 -o /dev/null -w '%{http_code} %{redirect_url}' http://$console/x")" = "308 https://$console/x"

finish
