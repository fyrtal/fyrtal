#!/usr/bin/env bash
# Deploying from a pipeline: the command line is fetched from the installation,
# a token limited to one project applies a spec, and the command's exit code
# says how the deploy went.
#
# The host container plays the pipeline's runner: it has nothing but curl.
#
# Usage: dev/try-ci.sh          run and clean up
#        KEEP=1 dev/try-ci.sh   leave the containers running afterwards
set -uo pipefail
source "$(dirname "$0")/lib.sh"
trap 'cleanup; rm -rf "$tmp"' EXIT
tmp="$(mktemp -d)"
# A deploy that cannot work should be given up on quickly here.
CONTROL_ENV=(-e FYRTAL_ROLLOUT_TIMEOUT=60)
start_stack
cp "$root"/dev/migrate/docker-compose.yml "$root"/dev/migrate/shop.env "$out/"
B="http://localhost:$UI_PORT"
case "$(docker exec "$host" uname -m)" in x86_64) arch=amd64 ;; *) arch=arm64 ;; esac

# fyrtal TOKEN ARGS...: runs the command line on the runner; its output lands in $tmp/out, its exit code is returned.
fyrtal() {
  local token="$1"; shift
  docker exec -e FYRTAL_URL="http://$control:7000" -e FYRTAL_TOKEN="$token" "$host" /tmp/fyrtal "$@" > "$tmp/out" 2>&1
}
said() { grep -q -- "$1" "$tmp/out"; }
post() { curl -s -m 60 -o "$tmp/body" -w '%{http_code}' -X POST -H "Authorization: Bearer $1" -H 'Content-Type: application/json' --data-raw "$3" "$B$2"; echo; cat "$tmp/body"; }
get() { curl -s -m 30 -o "$tmp/body" -w '%{http_code}' -H "Authorization: Bearer $1" "$B$2"; echo; cat "$tmp/body"; }
revision() { body_of "$(api GET /v1/projects/site)" | json "d['revision']"; }
page() { on_host "printf '%s' 'wget -q -T 5 -O - http://localhost:8080/index.html' > /tmp/command"; body_of "$(api POST "/v1/projects/site/pods/$(body_of "$(api GET /v1/projects/site)" | json "[p['id'] for p in d['pods'] if p['state']=='active'][0]")/exec" "$OWNER" /tmp/command)" | json "d['stdout'].strip()"; }

wait_until "host-a is registered" "any(h['seen'] for z in d['zones'] for h in z['hosts'])" /v1/zones || finish

echo "==> 1. the command line comes from the installation"
check "the runner downloads it without a token" on_host "curl -fsS http://$control:7000/cli/fyrtal-linux-$arch -o /tmp/fyrtal && chmod +x /tmp/fyrtal"
check "it runs there"                           on_host "/tmp/fyrtal --version"
check "a system there is none for is not found" test "$(on_host "curl -s -o /dev/null -w '%{http_code}' http://$control:7000/cli/fyrtal-plan9-mips")" = 404
check "nothing else can be fetched that way"    test "$(on_host "curl -s -o /dev/null -w '%{http_code}' --path-as-is http://$control:7000/cli/..%2Ffyrtal-control")" = 404

echo "==> 2. a first deploy"
fyrtal "$OWNER" deploy --file /out/ci.yaml; code=$?
check "a spec with a placeholder nobody filled in is refused on the runner" test "$code" = 1
check "naming the placeholder and its line"     said '${TAG} on line 10'
check "and nothing reached the installation"    test "$(status_of "$(api GET /v1/projects/site)")" = 404
fyrtal "$OWNER" deploy --file /out/ci.yaml --set TAG=1.36; code=$?
check "with a value, the deploy goes through and the command ends well" test "$code" = 0
check "it says so"                              said "Deployed."
check "and shows the pods"                      said "running"
check "the page is the one built with that tag" test "$(page)" = built-1.36

echo "==> 3. a token for the pipeline"
check "a token limited to a project cannot be an owner's" test "$(status_of "$(post "$OWNER" /v1/tokens '{"name":"ci","role":"owner","project":"site"}')")" = 422
check "nor be for a project that is not there"  test "$(status_of "$(post "$OWNER" /v1/tokens '{"name":"ci","role":"developer","project":"nope"}')")" = 404
made="$(post "$OWNER" /v1/tokens '{"name":"ci","role":"developer","project":"site"}')"
ci="$(body_of "$made" | json "d['token']")"
check "one is made for the project"             test "$(status_of "$made")" = 200
check "it says which project it is held to"     test "$(body_of "$(get "$ci" /v1/me)" | json "(d['role'], d['project'])")" = "('developer', 'site')"
check "another project is deployed by the owner" test "$(status_of "$(api PUT /v1/projects/watch/spec "$OWNER" /out/observe.yaml)")" = 200
for path in /v1/projects /v1/projects/watch /v1/projects/watch/secrets /v1/projects/site2 /v1/tokens /v1/members /v1/audit /v1/organization /v1/hosts; do
  check "the token is refused $path"            test "$(status_of "$(get "$ci" "$path")")" = 403
done
check "it cannot make tokens"                   test "$(status_of "$(post "$ci" /v1/tokens '{"name":"more","role":"developer"}')")" = 403
check "it reads its own project"                test "$(status_of "$(get "$ci" /v1/projects/site)")" = 200

echo "==> 4. the pipeline deploys"
before="$(revision)"
fyrtal "$ci" deploy --file /out/ci.yaml --set TAG=1.36.1; code=$?
check "a new tag is deployed with the project's token" test "$code" = 0
check "the steps were printed as they happened" said "services"
check "the revision moved on"                   test "$(revision)" = "$((before + 1))"
check "the page is the new build"               test "$(page)" = built-1.36.1
fyrtal "$ci" deploy --file /out/ci.yaml --set TAG=1.36.1; code=$?
check "the same build again is nothing to do, and no failure" test "$code" = 0
check "and says so"                             said "Nothing to do"
fyrtal "$ci" status site
check "the token shows the project's state"     said "last deploy done"
fyrtal "$ci" logs site web -n 5; code=$?
check "and reads its logs"                      test "$code" = 0
fyrtal "$ci" status watch; code=$?
check "but not another project's"               test "$code" = 1

echo "==> 5. a build that cannot run"
fyrtal "$ci" deploy --file /out/ci.yaml --set TAG=no-such-tag-anywhere --timeout 300; code=$?
check "the command fails when the deploy does"  test "$code" = 1
check "and says the deploy failed"              said "The deploy failed"
check "the build before it still serves"        test "$(page)" = built-1.36.1

echo "==> 6. bringing things in from the command line"
fyrtal "$ci" secrets site /out/shop.env; code=$?
check "secrets are stored from a file"          test "$code" = 0
check "their names are printed"                 said "MAIL_PASSWORD"
check "their values are not"                    test "$(grep -c 'p@ss\|session secret' "$tmp/out")" = 0
fyrtal "$OWNER" translate /out/docker-compose.yml --project moved; code=$?
check "a compose file is translated"            test "$code" = 0
check "the spec is what is printed"             said "kind: Application"
check "with the notes beside it"                said "warning:"

echo "==> 7. taking the token away"
id="$(body_of "$made" | json "d['id']")"
check "the owner revokes it"                    test "$(curl -s -o /dev/null -w '%{http_code}' -X DELETE -H "Authorization: Bearer $OWNER" "$B/v1/tokens/$id")" = 200
fyrtal "$ci" status site; code=$?
check "the pipeline is refused from then on"    test "$code" = 1
check "and told why"                            said "the token was not accepted"

finish
