#!/usr/bin/env bash
# Moving in from another platform: a docker-compose file, a Heroku app and a
# Fly app are translated into specs; the compose one is deployed and works;
# secrets come in many at a time; and the console can say whether a hostname's
# DNS points here yet.
#
# Usage: dev/try-migrate.sh          run and clean up
#        KEEP=1 dev/try-migrate.sh   leave the containers running afterwards
set -uo pipefail
source "$(dirname "$0")/lib.sh"
trap 'cleanup; rm -rf "$tmp"' EXIT
tmp="$(mktemp -d)"
CONTROL_ENV=(-e FYRTAL_APPS_DOMAIN=apps.fyrtal.test -e FYRTAL_EDGE_HOSTNAME=localhost)
start_stack
B="http://localhost:$UI_PORT"
files="$(dirname "$0")/migrate"

# call METHOD PATH [@FILE [CONTENT-TYPE]]: a request by the owner's token from this machine.
call() {
  local args=(-s -m 60 -o "$tmp/body" -w '%{http_code}' -X "$1" -H "Authorization: Bearer $OWNER")
  [ -n "${3-}" ] && args+=(-H "Content-Type: ${4-text/plain}" --data-binary "$3")
  : > "$tmp/body"
  curl "${args[@]}" "$B$2"; echo; cat "$tmp/body"
}
# translate PROJECT MAIN [EXTRA [IMAGE]]: asks for a spec; the answer's body lands in $tmp/imported.json.
translate() {
  python3 - "$1" "$2" "${3-}" "${4-}" > "$tmp/request.json" <<'PY'
import json, sys
project, main, extra, image = sys.argv[1:5]
body = {"project": project, "main": open(main).read()}
if extra: body["extra"] = open(extra).read()
if image: body["image"] = image
print(json.dumps(body))
PY
  local r; r="$(call POST /v1/import "@$tmp/request.json" application/json)"
  body_of "$r" > "$tmp/imported.json"
  status_of "$r"
}
got() { json "$1" < "$tmp/imported.json"; }

wait_until "host-a is registered" "any(h['seen'] for z in d['zones'] for h in z['hosts'])" /v1/zones || finish

echo "==> 1. a docker-compose file"
check "it is translated"                                test "$(translate shop "$files/docker-compose.yml")" = 200
check "and recognised for what it is"                   test "$(got "d['source']")" = compose
check "the result is a valid spec"                      test "$(got "d['problems']")" = "[]"
check "the secret in it is taken out, with its value"   test "$(got "[(x['name'], x['value']) for x in d['secrets'] if x['name']=='SESSION_SECRET']")" = "[('SESSION_SECRET', 'not-so-secret')]"
check "its value is not in the spec's text"             test "$(got "'not-so-secret' in d['spec'] or 'devpassword' in d['spec']")" = False
check "the cache gets a note on what changes for it"    test "$(got "any(n['about']=='cache' for n in d['notes'])")" = True
# The test host's volume pool is small; two volumes of the translation's 1Gi do not fit.
got "d['spec']" | sed 's/storage: 1Gi/storage: 250Mi/' > "$tmp/shop.yaml"
check "the address of the API now points at localhost"  grep -q 'API_URL: "\?http://localhost:9000' "$tmp/shop.yaml"
check "the database's own address is left to Fyrtal"    test "$(grep -c DATABASE_URL "$tmp/shop.yaml" | tr -d ' ')" = 0

echo "==> 2. deploying the translation"
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(json.dumps({x["name"]: x["value"] for x in d["secrets"] if x["value"] is not None}))' "$tmp/imported.json" > "$tmp/secrets.json"
r="$(call POST /v1/projects/shop/secrets "@$tmp/secrets.json" application/json)"
check "the secrets found are stored in one request"     test "$(status_of "$r")" = 200
check "the spec is accepted"                            test "$(status_of "$(call PUT /v1/projects/shop/spec "@$tmp/shop.yaml")")" = 200
settled shop
wait_until "everything in it runs" "d['deploy']['state']=='done' and all(p['phase']=='running' for p in d['pods'])" /v1/projects/shop
project() { body_of "$(api GET /v1/projects/shop)"; }
kinds="$(project | json "sorted((n['kind'], n['name']) for n in d['graph']['nodes'] if n['kind'] != 'ingress')")"
check "the PostgreSQL and Redis images became databases" test "$kinds" = "[('database', 'cache'), ('database', 'db'), ('service', 'api'), ('service', 'web')]"
check "each with its engine"                            test "$(project | json "sorted((n['name'], n['engine']) for n in d['graph']['nodes'] if n['kind']=='database')")" = "[('cache', 'redis'), ('db', 'postgres')]"
check "with the version the file had"                   test "$(project | json "[n['version'] for n in d['graph']['nodes'] if n['name']=='db']")" = "['16']"
check "the published port made the front public"        test "$(project | json "[h['hostname'] for h in d['hostnames']]")" = "['web-shop.apps.fyrtal.test']"
web="$(project | json "[p['id'] for p in d['pods'] if p['service']=='web'][0]")"
api_pod="$(project | json "[p['id'] for p in d['pods'] if p['service']=='api'][0]")"
on_host "printf '%s' 'wget -q -T 5 -O - \$API_URL/index.html' > /tmp/command"
check "the front reaches the API at the rewritten address" \
  test "$(body_of "$(api POST "/v1/projects/shop/pods/$web/exec" "$OWNER" /tmp/command)" | json "d['stdout'].strip()")" = shop-api
on_host "printf '%s' 'echo \$DATABASE_URL | cut -d@ -f2' > /tmp/command"
check "the API is given the database's address by Fyrtal" \
  test "$(body_of "$(api POST "/v1/projects/shop/pods/$api_pod/exec" "$OWNER" /tmp/command)" | json "d['stdout'].strip()")" = "localhost:10000/app"

echo "==> 3. the data stays usable"
sed 's/version: "\{0,1\}16"\{0,1\}/version: "17"/' "$tmp/shop.yaml" > "$tmp/shop17.yaml"
r="$(call PUT /v1/projects/shop/spec "@$tmp/shop17.yaml")"
check "a change of PostgreSQL's major version is refused" test "$(status_of "$r")" = 409
check "with what to do instead"                           grep -q "from 16 to 17" <<<"$(body_of "$r")"

echo "==> 4. secrets, many at a time"
before="$(body_of "$(api GET /v1/projects/shop/deploys)" | json "len(d['deploys'])")"
r="$(call POST /v1/projects/shop/secrets "@$files/shop.env")"
check "a .env file is stored whole"                     test "$(body_of "$r" | json "sorted(x['name'] for x in d['secrets'])")" = "['EMPTY', 'MAIL_PASSWORD', 'SESSION_SECRET']"
check "the pods that use one of them are replaced"      test "$(body_of "$r" | json "d['pods_replaced'] > 0")" = True
settled shop
check "by one deploy, not one for each secret"          test "$(body_of "$(api GET /v1/projects/shop/deploys)" | json "len(d['deploys']) - $before")" = 1
check "the output of 'heroku config' is understood too" test "$(body_of "$(call POST /v1/projects/blog/secrets "@$files/heroku-config.txt")" | json "sorted(x['name'] for x in d['secrets'])")" = "['RAILS_ENV', 'SECRET_KEY_BASE', 'STRIPE_API_KEY']"
printf 'GOOD=1\nnot a line\n' > "$tmp/bad.env"
check "a text with a line that is none is refused"      test "$(status_of "$(call POST /v1/projects/blog/secrets "@$tmp/bad.env")")" = 422
check "and nothing of it is stored"                     test "$(body_of "$(api GET /v1/projects/blog/secrets)" | json "'GOOD' in [x['name'] for x in d['secrets']]")" = False
check "no value comes back, as ever"                    test "$(body_of "$(api GET /v1/projects/shop/secrets)" | grep -c 'session secret\|p@ss')" = 0

echo "==> 5. a Heroku app"
check "a Procfile with app.json is translated"          test "$(translate blog "$files/Procfile" "$files/app.json" registry.example.com/blog:1)" = 200
check "and recognised"                                  test "$(got "d['source']")" = heroku
check "the result is a valid spec"                      test "$(got "d['problems']")" = "[]"
# The test host's volume pool is small; the translation's guess of 1Gi does not fit beside the shop's.
got "d['spec']" | sed 's/storage: 1Gi/storage: 200Mi/' > "$tmp/blog.yaml"
r="$(call PUT '/v1/projects/blog/spec?dry_run=true' "@$tmp/blog.yaml")"
check "which plans, with the secrets set above"         test "$(status_of "$r")" = 200
check "web and worker are services, the release phase a job that runs before each deploy" \
  test "$(body_of "$r" | json "sorted((n['kind'], n['name'], n.get('run')) for n in d['graph']['nodes'] if n['kind'] in ('service','job'))")" = "[('job', 'release', 'beforeDeploy'), ('service', 'web', None), ('service', 'worker', None)]"
check "the Postgres and Redis add-ons are databases"    test "$(body_of "$r" | json "sorted(n['engine'] for n in d['graph']['nodes'] if n['kind']=='database')")" = "['postgres', 'redis']"
check "the two web dynos are two replicas"              test "$(body_of "$r" | json "[n['replicas'] for n in d['graph']['nodes'] if n['name']=='web']")" = "[2]"

echo "==> 6. a Fly app"
check "a fly.toml is translated"                        test "$(translate notes "$files/fly.toml")" = 200
check "and recognised"                                  test "$(got "d['source']")" = fly
check "the result is a valid spec"                      test "$(got "d['problems']")" = "[]"
got "d['spec']" > "$tmp/notes.yaml"
r="$(call PUT '/v1/projects/notes/spec?dry_run=true' "@$tmp/notes.yaml")"
check "which plans"                                     test "$(status_of "$r")" = 200
check "each process is a service, the release command a job" \
  test "$(body_of "$r" | json "sorted((n['kind'], n['name']) for n in d['graph']['nodes'] if n['kind'] in ('service','job'))")" = "[('job', 'release'), ('service', 'app'), ('service', 'worker')]"
check "the image is the one the file names"             test "$(body_of "$r" | json "{n['image'] for n in d['graph']['nodes'] if n['kind']=='service'}")" = "{'ghcr.io/example/notes:1.4'}"
check "the volume is named as not carried over"         test "$(got "any(n['level']=='warning' and ('mount' in n['text'].lower() or 'volume' in n['text'].lower()) for n in d['notes'])")" = True
check "so is stopping when idle"                        test "$(got "any('zero' in n['text'].lower() or 'stop' in n['text'].lower() for n in d['notes'])")" = True

echo "==> 6b. Kubernetes manifests"
check "manifests are translated"                        test "$(translate kube "$files/kubernetes.yaml")" = 200
check "and recognised"                                  test "$(got "d['source']")" = kubernetes
check "the result is a valid spec"                      test "$(got "d['problems']")" = "[]"
got "d['spec']" > "$tmp/kube.yaml"
check "the secret is listed in the spec"                 grep -q "secrets: \[SESSION_SECRET\]" "$tmp/kube.yaml"
# A plan is refused while a listed secret has no value, and a project that does not exist has none.
sed "/^  secrets:/d" "$tmp/kube.yaml" > "$tmp/kube-plan.yaml"
r="$(call PUT '/v1/projects/kube/spec?dry_run=true' "@$tmp/kube-plan.yaml")"
check "which plans"                                     test "$(status_of "$r")" = 200
check "workloads are services, the CronJob a job, PostgreSQL a database" \
  test "$(body_of "$r" | json "sorted((n['kind'], n['name']) for n in d['graph']['nodes'] if n['kind'] != 'ingress')")" = "[('database', 'db'), ('job', 'nightly'), ('service', 'api-server'), ('service', 'front')]"
check "the Service's name now points at localhost"      grep -q 'API_URL: "\?http://localhost:9000/' "$tmp/kube.yaml"
check "the Ingress host is the service's own hostname"  grep -q 'host: kube.example.com' "$tmp/kube.yaml"
check "the value from the Secret is taken out"          test "$(got "[(x['name'], x['value']) for x in d['secrets']]")" = "[('SESSION_SECRET', 'not-so-secret-either')]"
check "its value and the database password are not in the spec" test "$(got "'not-so-secret-either' in d['spec'] or 'devpassword' in d['spec']")" = False
check "the mesh sidecar is said to be left out"         test "$(got "any('linkerd-proxy' in n['text'] for n in d['notes'])")" = True
check "so is what describes the cluster"                test "$(got "any('NetworkPolicy' in n['text'] for n in d['notes'])")" = True
printf '{"project":"x","main":"{{- if .Values.on }}\\nkind: Deployment\\n{{- end }}\\n","source":"kubernetes"}' > "$tmp/request.json"
r="$(call POST /v1/import "@$tmp/request.json" application/json)"
check "a chart template is refused with what to do"     grep -q "helm template" <<<"$(body_of "$r")"

echo "==> 7. what is refused"
printf '{"project":"x","main":"just some words"}' > "$tmp/request.json"
check "a text that is none of the four"                test "$(status_of "$(call POST /v1/import "@$tmp/request.json" application/json)")" = 422
check "translating changes nothing: no project appears" test "$(status_of "$(api GET /v1/projects/notes)")" = 404
check "nor the one from the manifests"                   test "$(status_of "$(api GET /v1/projects/kube)")" = 404

echo "==> 8. switching a hostname over"
r="$(call GET /v1/projects/shop/hostnames/web-shop.apps.fyrtal.test/dns)"
check "DNS is asked about a hostname of the project"    test "$(status_of "$r")" = 200
check "the answer names the edge and its addresses"     test "$(body_of "$r" | json "(d['edge'], len(d['expected']) > 0)")" = "('localhost', True)"
check "a name that resolves nowhere does not point here" test "$(body_of "$r" | json "(d['found'], d['points_here'])")" = "([], False)"
check "a hostname of no project is not looked up"       test "$(status_of "$(call GET /v1/projects/shop/hostnames/example.com/dns)")" = 404

finish
