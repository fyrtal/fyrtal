#!/usr/bin/env bash
# The K8s-migration gaps, on a real installation:
#
# - `fyrtal proxy`: psql on a "laptop" reaches a database with no public address.
# - Sign-in through an organization's own OpenID Connect provider (Keycloak),
#   joining by a claimed domain; a provider's user outside the domain is refused.
# - Roles per environment: a member narrowed to viewer cannot deploy or proxy there.
# - Alert hooks: a Slack-style and a signed webhook receive a test and a real notice.
# - The project's metrics in the Prometheus format.
#
# Usage: dev/try-access.sh          run and clean up
#        KEEP=1 dev/try-access.sh   leave the containers running afterwards
set -uo pipefail
source "$(dirname "$0")/lib.sh"
keycloak="$stack-keycloak"
hooks="$stack-hooks"
laptop="$stack-laptop"
extra_cleanup() {
  [ "${KEEP:-0}" = 1 ] || docker rm -f "$keycloak" "$hooks" "$laptop" >/dev/null 2>&1
  cleanup
}
trap extra_cleanup EXIT

CONTROL_ENV=(-e "FYRTAL_CONSOLE_URL=http://$control:7000" -e FYRTAL_OUTBOUND_ALLOW_PRIVATE=true)
start_stack
cp "$root/dev/oidc-login.sh" "$out/"
# to_host FILE: writes standard input to FILE on the host (docker exec passes stdin only with -i).
to_host() { docker exec -i "$host" sh -c "cat > $1"; }

echo "==> 0. stand-ins: a company's Keycloak, a Slack-like receiver, a developer's laptop"
docker run -d --name "$keycloak" --network "$net" --network-alias keycloak \
  -v "$root/dev/specs/keycloak-acme.json:/opt/keycloak/data/import/acme.json:ro" \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
  quay.io/keycloak/keycloak:26.0 start-dev --import-realm >/dev/null
docker run -d --name "$hooks" --network "$net" --network-alias hooks \
  -v "$root/dev/hook-stub.py:/hook.py:ro" python:3-alpine python3 -u /hook.py >/dev/null
docker run -d --name "$laptop" --network "$net" -v "$out":/out:ro postgres:17 sleep infinity >/dev/null
for _ in $(seq 1 120); do
  on_host "curl -sf -m 3 http://keycloak:8080/realms/acme/.well-known/openid-configuration" >/dev/null 2>&1 && break
  sleep 1
done
check "Keycloak publishes the realm's discovery document" on_host "curl -sf -m 3 http://keycloak:8080/realms/acme/.well-known/openid-configuration"

wait_until "host-a is registered" "any(h['seen'] for z in d['zones'] for h in z['hosts'])" /v1/zones || finish

echo "==> 1. a database and an application that uses it"
check "the deploy is accepted" test "$(status_of "$(api PUT /v1/projects/notes/spec "$OWNER" /out/db-notes.yaml)")" = 200
wait_until "both run and the database is healthy" \
  "len(d['pods'])==2 and all(p['phase']=='running' for p in d['pods']) and [p['health'] for p in d['pods'] if p['service']=='main']==['healthy']" /v1/projects/notes
app_pod="$(body_of "$(api GET /v1/projects/notes)" | json "[p['id'] for p in d['pods'] if p['service']=='app'][0]")"
wait_on_host "the application writes rows through the mesh" \
  "[ \"\$(grep -c '\"stream\":\"stdout\",\"line\":\"[0-9]' /var/lib/fyrtal/pods/$app_pod/logs/log.jsonl)\" -ge 3 ]"
check "the database's supervisor got a list of callers" \
  on_host "grep -q 'app\\.' /var/lib/fyrtal/pods/\$(ls /var/lib/fyrtal/pods | grep ^main- | head -1)/access.json"
environment="$(body_of "$(api GET /v1/projects)" | json "[p['environment'] for p in d['projects'] if p['name']=='notes'][0]")"

echo "==> 2. fyrtal proxy: psql on a laptop reaches the database"
# Not a `case` inside $( ): the bash macOS ships misreads its parentheses.
arch=arm64; [ "$(uname -m)" = x86_64 ] && arch=amd64
cli="/out/cli/fyrtal-linux-$arch"
docker exec -d "$laptop" sh -c "$cli --url http://$control:7000 --token $OWNER proxy notes main >/tmp/proxy.log 2>&1"
for _ in $(seq 1 20); do docker exec "$laptop" grep -q Forwarding /tmp/proxy.log 2>/dev/null && break; sleep 0.5; done
check "the proxy listens on the laptop's 127.0.0.1:5432" docker exec "$laptop" grep -q "Forwarding 127.0.0.1:5432 to main" /tmp/proxy.log
url="$(on_host "grep '^DATABASE_URL=' /run/fyrtal/pods/$app_pod/env | cut -d= -f2- | sed 's/localhost:10000/127.0.0.1:5432/'")"
lpsql() { docker exec "$laptop" psql "$url" -qAtc "$1"; }
check "psql on the laptop reads the application's rows" test "$(lpsql 'select count(*) > 0 from notes')" = t
check "and writes through the same tunnel" test "$(lpsql "insert into notes (body) values ('from the laptop') returning body")" = "from the laptop"
check "several connections at once" bash -c "for i in 1 2 3 4; do docker exec $laptop psql '$url' -Atc 'select pg_sleep(0.3), 1' & done; wait"
check "each connection is in the audit log" bash -c "[ \"\$(curl -s 'http://127.0.0.1:$UI_PORT/v1/audit' -H 'Authorization: Bearer $OWNER' | grep -o 'pod.proxy' | wc -l)\" -ge 3 ]"
r="$(api GET "/v1/projects/notes/proxy/nothing")"
check "a name that is no pod is refused" test "$(status_of "$r")" = 404

echo "==> 3. sign-in through the organization's own provider"
to_host /tmp/sso.json <<<'{"domains":["acme.dev"],"role":"developer"}'
to_host /tmp/oidc.json <<<'{"issuer":"http://keycloak:8080/realms/acme","client_id":"fyrtal-console","client_secret":"dev-oidc-client-secret"}'
api_file() { local method="$1" path="$2" file="$3"
  on_host "code=\$(curl -s -m 40 -o /tmp/api.body -w '%{http_code}' -X $method http://$control:7000$path -H 'Authorization: Bearer $OWNER' -H 'Content-Type: application/json' --data-binary @$file); echo \$code; cat /tmp/api.body"; }
r="$(api_file PUT /v1/organization/sso /tmp/sso.json)"
check "the owner claims acme.dev"                 test "$(status_of "$r")" = 200
r="$(api_file PUT /v1/organization/oidc /tmp/oidc.json)"
check "and connects the company's Keycloak"      test "$(status_of "$r")" = 200
check "the sign-in page offers the company's SSO" test "$(body_of "$(api GET /v1/auth/config "")" | json "d['oidc']")" = True

landed="$(on_host "/out/oidc-login.sh http://$control:7000 bob@acme.dev bob bob-dev-password /tmp/bob.jar")"
check "bob comes back to the console signed in"   test "$landed" = "http://$control:7000/#/"
bob() { local method="$1" path="$2"; shift 2
  on_host "code=\$(curl -s -m 40 -o /tmp/bob.body -w '%{http_code}' -b /tmp/bob.jar -H 'x-fyrtal-console: 1' -X $method http://$control:7000$path $*); echo \$code; cat /tmp/bob.body"; }
r="$(bob GET /v1/me)"
check "the session is bob's"                      body_has '"bob@acme.dev"'
check "he joined as a developer"                  body_has '"developer"'
landed="$(on_host "/out/oidc-login.sh http://$control:7000 mallory@elsewhere.dev mallory mallory-dev-password /tmp/mallory.jar" 2>&1)"
check "the provider's user outside the domain is refused" grep -q "sso_error" <<<"$landed"
check_fails "and has no session" on_host "curl -sf -b /tmp/mallory.jar -H 'x-fyrtal-console: 1' http://$control:7000/v1/me"

echo "==> 4. roles per environment"
bob_id="$(body_of "$(api GET /v1/members)" | json "[m['id'] for m in d['members'] if m['email']=='bob@acme.dev'][0]")"
to_host /tmp/caps.json <<<"{\"environments\":{\"$environment\":\"viewer\"}}"
r="$(api_file PUT "/v1/members/$bob_id/environments" /tmp/caps.json)"
check "the owner narrows bob to viewer in $environment" test "$(status_of "$r")" = 200
on_host "cp /out/db-notes.yaml /tmp/notes.yaml"
check "bob still reads the project"               test "$(status_of "$(bob GET /v1/projects/notes)")" = 200
r="$(bob PUT /v1/projects/notes/spec "--data-binary @/tmp/notes.yaml")"
check "but may not deploy it"                     test "$(status_of "$r")" = 403
check "nor proxy to its database"                 test "$(status_of "$(bob GET /v1/projects/notes/proxy/main)")" = 403
to_host /tmp/caps.json <<<'{"environments":{}}'
api_file PUT "/v1/members/$bob_id/environments" /tmp/caps.json >/dev/null
check "without the limit he may deploy again"     test "$(status_of "$(bob PUT /v1/projects/notes/spec "--data-binary @/tmp/notes.yaml")")" = 200

echo "==> 5. alerts to Slack and a signed webhook"
to_host /tmp/slack.json <<<'{"kind":"slack","name":"#ops","url":"http://hooks:8080/slack"}'
to_host /tmp/webhook.json <<<'{"kind":"webhook","name":"pager","url":"http://hooks:8080/webhook"}'
r="$(api_file POST /v1/organization/hooks /tmp/slack.json)";   slack_id="$(body_of "$r" | json "d['id']")"
r="$(api_file POST /v1/organization/hooks /tmp/webhook.json)"; hook_id="$(body_of "$r" | json "d['id']")"; secret="$(body_of "$r" | json "d['secret']")"
check "both hooks are added, the webhook with a secret" test "${#secret}" = 64
check "a test reaches the Slack-like receiver" test "$(status_of "$(api POST "/v1/organization/hooks/$slack_id/test")")" = 200
check "a test reaches the webhook"             test "$(status_of "$(api POST "/v1/organization/hooks/$hook_id/test")")" = 200
check "Slack got Slack's format"               docker exec "$hooks" python3 -c "
import json
calls = [json.loads(l) for l in open('/tmp/hooks.jsonl') if json.loads(l)['path'] == '/slack']
assert json.loads(calls[0]['body'])['text'].startswith('*A test from Fyrtal*')"
check "the webhook's signature is the HMAC of its body" docker exec "$hooks" python3 -c "
import hmac, hashlib, json
for l in open('/tmp/hooks.jsonl'):
    r = json.loads(l)
    if r['path'] == '/webhook':
        want = 'sha256=' + hmac.new(b'$secret', r['body'].encode(), hashlib.sha256).hexdigest()
        assert r['signature'] == want, (r['signature'], want)
        break
else:
    raise SystemExit('no webhook call')"
check "a deploy that fails" test "$(status_of "$(api PUT /v1/projects/store/spec "$OWNER" /out/deploy-bad-job.yaml)")" = 200
settled store
for _ in $(seq 1 30); do docker exec "$hooks" grep -q 'event\\": \\"deploy' /tmp/hooks.jsonl && break; sleep 1; done
check "is told to both hooks" test "$(docker exec "$hooks" grep -c 'event\\": \\"deploy\|Deploy [0-9]* of project store failed' /tmp/hooks.jsonl)" -ge 2

echo "==> 6. metrics for Prometheus"
r="$(api GET /v1/projects/notes/metrics)"
check "the endpoint answers"                       test "$(status_of "$r")" = 200
check "with the database's health"                 body_has 'fyrtal_pod_healthy{project="notes",service="main"'
check "and the application's connections to it"    body_has 'fyrtal_connections_total{project="notes",service="app",pod="[^"]*",direction="uses",peer="main"}'

finish
