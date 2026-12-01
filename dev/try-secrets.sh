#!/usr/bin/env bash
# Project secrets, from the API to a running container.
#
# Checks that pods receive their secrets, that a new value replaces the pods,
# that values survive a reboot without the control plane, and above all where
# the values are NOT: the database, the host's state directory, command lines,
# the audit log.
#
# Usage: dev/try-secrets.sh          run and clean up
#        KEEP=1 dev/try-secrets.sh   leave the containers running afterwards
set -uo pipefail
source "$(dirname "$0")/lib.sh"
trap cleanup EXIT
start_stack

state=/var/lib/fyrtal
ALPHA='s3cr3t-alpha-111'
BETA='s3cr3t-beta-222'
DB_PW='p@ss w0rd=#1'

# set_secret NAME VALUE -> prints "<status>\n<body>"
set_secret() {
  docker exec -i "$host" bash -c 'cat > /tmp/secret.value' <<<"$2"
  # The here-string adds a line break that is not part of the value.
  on_host 'printf %s "$(cat /tmp/secret.value)" > /tmp/secret.value'
  api PUT "/v1/projects/vault/secrets/$1" "$OWNER" /tmp/secret.value
}
web_address() { body_of "$(api GET /v1/projects/vault)" | json "d['pods'][0]['address']"; }
web_page() { on_host "curl -sf -m 5 'http://[$(web_address)]:8080/index.html'"; }
# found_on_host TEXT: whether TEXT appears anywhere in the agent's persistent state.
found_on_host() { on_host "grep -rlF -- '$1' $state"; }
found_in_database() { docker exec "$db" pg_dump -U postgres postgres | grep -qF -- "$1"; }
# The text is read from a file, so the search itself does not put it on a command line.
found_in_command_lines() {
  docker exec -i "$host" bash -c 'cat > /tmp/needle' <<<"$1"
  on_host 'cat /proc/[0-9]*/cmdline 2>/dev/null | tr "\0" " " | grep -qFf /tmp/needle'
}

wait_until "host-a is registered" "len(d['zones'])==1" /v1/zones

echo "==> 1. a deploy that needs unset secrets is refused"
r="$(api PUT /v1/projects/vault/spec "$OWNER" /out/secrets-app.yaml)"
check "status is 409"                    test "$(status_of "$r")" = 409
check "both missing secrets are named"   test "$(body_of "$r" | json "len(d['problems'])")" = 2
check "nothing was created"              test "$(status_of "$(api GET /v1/projects/vault)")" = 404

echo "==> 2. setting secrets"
r="$(set_secret API_KEY "$ALPHA")"
check "API_KEY is accepted"              test "$(status_of "$r")" = 200
check "its version is 1"                 test "$(body_of "$r" | json "d['version']")" = 1
check "DB_PASSWORD is accepted"          test "$(status_of "$(set_secret DB_PASSWORD "$DB_PW")")" = 200
check "a name that is not a variable name is refused" test "$(status_of "$(set_secret 'not-a-name' x)")" = 422
# Line breaks are allowed (dev/try-data.sh follows one into a pod); a zero byte cannot be passed to a program.
on_host 'printf "before\0after" > /tmp/zero.value'
check "a value with a zero byte is refused" test "$(status_of "$(api PUT /v1/projects/vault/secrets/ZERO "$OWNER" /tmp/zero.value)")" = 422

echo "==> 3. values cannot be read back"
r="$(api GET /v1/projects/vault/secrets)"
check "the list names both secrets"      test "$(body_of "$r" | json "[s['name'] for s in d['secrets']]")" = "['API_KEY', 'DB_PASSWORD']"
check_fails "the list does not contain a value" body_has "$ALPHA"
check "there is no route to read one"    test "$(status_of "$(api GET /v1/projects/vault/secrets/API_KEY)")" = 405

echo "==> 4. the pod receives them"
check "the deploy is accepted now"       test "$(status_of "$(api PUT /v1/projects/vault/spec "$OWNER" /out/secrets-app.yaml)")" = 200
wait_until "the pod is running" "len(d['pods'])==1 and d['pods'][0]['phase']=='running'" /v1/projects/vault
pod="$(body_of "$(api GET /v1/projects/vault)" | json "d['pods'][0]['id']")"
wait_on_host "the application sees both values exactly" \
  "curl -sf -m 5 'http://[$(web_address)]:8080/index.html' | grep -qxF -- 'key=$ALPHA db=$DB_PW'"

echo "==> 5. where the values are not"
check_fails "not in the control plane's database"        found_in_database "$ALPHA"
check_fails "not in the host's state directory"          found_on_host "$ALPHA"
check_fails "not on any command line on the host"        found_in_command_lines "$ALPHA"
check_fails "not in the audit log"                       bash -c "$(declare -f api status_of body_of); control=$control host=$host OWNER=$OWNER; api GET /v1/audit | grep -qF -- '$ALPHA'"
check "the pod's spec lists only the names"              on_host "grep -q '\"API_KEY\"' $state/pods/$pod/spec.json"
check "the host keeps its copy sealed"                   on_host "grep -q '\"private_sealed\": \"v1\\.' $state/desired.json"
check "the env file is outside the state directory, owner only" \
  on_host "[ \"\$(stat -c %a /run/fyrtal/pods/$pod/env)\" = 600 ] && grep -qF -- 'API_KEY=$ALPHA' /run/fyrtal/pods/$pod/env"

echo "==> 6. a new value replaces the pod"
settled vault
r="$(set_secret API_KEY "$BETA")"
check "the new value is accepted"        test "$(status_of "$r")" = 200
check "its version is 2"                 test "$(body_of "$r" | json "d['version']")" = 2
check "one pod is replaced"              test "$(body_of "$r" | json "d['pods_replaced']")" = 1
wait_until "a different pod is running"  "len(d['pods'])==1 and d['pods'][0]['phase']=='running' and d['pods'][0]['id']!='$pod'" /v1/projects/vault
wait_on_host "the application sees the new value" \
  "curl -sf -m 5 'http://[$(web_address)]:8080/index.html' | grep -qxF -- 'key=$BETA db=$DB_PW'"
wait_on_host "the old env file is gone"  "! test -e /run/fyrtal/pods/$pod/env"
settled vault
pod="$(body_of "$(api GET /v1/projects/vault)" | json "d['pods'][0]['id']")"

echo "==> 7. secrets that are in use cannot be deleted"
check "deleting API_KEY is refused"      test "$(status_of "$(api DELETE /v1/projects/vault/secrets/API_KEY)")" = 409
check "an unused secret can be set"      test "$(status_of "$(set_secret EXTRA unused)")" = 200
check "and deleted"                      test "$(status_of "$(api DELETE /v1/projects/vault/secrets/EXTRA)")" = 200
check "setting it replaced no pod"       test "$(body_of "$(api GET /v1/projects/vault)" | json "d['pods'][0]['id']")" = "$pod"

echo "==> 8. after a reboot without the control plane, the pod still has its secrets"
addr="$(web_address)"
docker stop "$control" >/dev/null
reboot_host
on_host 'rm -rf /run/fyrtal'   # /run does not survive a real reboot
start_agent
wait_on_host "the application is back with the current value" \
  "curl -sf -m 5 'http://[$addr]:8080/index.html' | grep -qxF -- 'key=$BETA db=$DB_PW'"
check_fails "the value is still not in the state directory" found_on_host "$BETA"

echo "==> 9. without its key the host cannot open its copy, and the pod does not start"
reboot_host
on_host "rm -rf /run/fyrtal; printf %s $MASTER > $state/host-secrets.key"   # some other key
start_agent
sleep 8
check "no container is running"          on_host '[ "$(podman ps -q | wc -l)" = 0 ]'
check "the supervisor says which secret it lacks" on_host "grep -q 'secret API_KEY was not provided' $state/pods/$pod/supervisor.log"
docker start "$control" >/dev/null
wait_for_control
wait_on_host "once the control plane is back, the pod starts with its secrets" \
  "curl -sf -m 5 'http://[$addr]:8080/index.html' | grep -qxF -- 'key=$BETA db=$DB_PW'"

echo "==> 10. audit log"
r="$(api GET /v1/audit)"
check "every change to a secret is recorded" test "$(body_of "$r" | json "sum(e['action']=='secret.set' for e in d['entries'])")" = 4
check "the deletion is recorded"         test "$(body_of "$r" | json "sum(e['action']=='secret.delete' for e in d['entries'])")" = 1
check_fails "no value appears in it"     body_has "$BETA"

finish
