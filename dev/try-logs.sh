#!/usr/bin/env bash
# Logs sent on to a Loki that is a service of the same project.
#
# Nothing is sent unless the spec names where logs go. Then every pod's
# supervisor follows the pod's log and pushes each line through the mesh, with
# the pod's certificate as the only credential.
#
# Usage: dev/try-logs.sh          run and clean up
#        KEEP=1 dev/try-logs.sh   leave the containers running afterwards
set -uo pipefail
source "$(dirname "$0")/lib.sh"
trap 'cleanup; rm -rf "$tmp"' EXIT
tmp="$(mktemp -d)"
start_stack

pods=/var/lib/fyrtal/pods
B="http://localhost:$UI_PORT"
project() { body_of "$(api GET /v1/projects/chatter)"; }
field() { project | json "[p['$2'] for p in d['pods'] if p['service']=='$1'][0]"; }
ids() { project | json "sorted(p['id'] for p in d['pods'] if p['kind'] != 'job')"; }
in_pod() { docker exec "$host" podman exec "fy-$1" sh -c "$2"; }
apply() { curl -s -m 60 -X PUT -H "Authorization: Bearer $OWNER" -H 'Content-Type: text/plain' --data-binary "@$1" "$B/v1/projects/chatter/spec${2-}"; }
# held SELECTOR EXPR: evaluates EXPR over what Loki holds for the selector, as a list `s` of
# (labels, [lines]) per stream. The selector is given URL-encoded: {service="talker"} is %7Bservice%3D%22talker%22%7D.
held() {
  in_pod "$reader" "wget -q -T 10 -O - 'http://localhost:3100/loki/api/v1/query_range?limit=5000&direction=forward&since=1h&query=$1'" 2>/dev/null \
    | python3 -c 'import json,sys
d = json.load(sys.stdin)
s = [(r["stream"], [v[1] for v in r["values"]]) for r in d["data"]["result"]]
print(eval(sys.argv[1]))' "$2" 2>/dev/null
}
TALKER='%7Bservice%3D%22talker%22%7D'
talk_numbers='sorted(int(l.split()[1]) for _, lines in s for l in lines if l.startswith("talk "))'
# until_true COMMAND...: waits up to a minute and a half for the command to succeed.
until_true() { for _ in $(seq 1 90); do "$@" && return 0; sleep 1; done; return 1; }

wait_until "host-a is registered" "any(h['seen'] for z in d['zones'] for h in z['hosts'])" /v1/zones || finish

echo "==> 1. a project with a Loki in it, and nothing sent yet"
check "it is deployed" test "$(status_of "$(api PUT /v1/projects/chatter/spec "$OWNER" /out/logs.yaml)")" = 200
settled chatter
wait_until "its three pods run and Loki is ready" "len(d['pods'])==3 and all(p['phase']=='running' for p in d['pods']) and all(p['health']=='healthy' for p in d['pods'] if p['service']=='loki')" /v1/projects/chatter
reader="$(field reader id)"
talker="$(field talker id)"
before="$(ids)"
sleep 5
check "Loki answers and holds nothing of the talker" test "$(held "$TALKER" 'len(s)')" = 0

echo "==> 2. the spec names where logs go"
python3 - "$(dirname "$0")/specs/logs.yaml" > "$tmp/with-logs.yaml" <<'PY'
import sys
print(open(sys.argv[1]).read().replace("  zone: dev-1\n", "  zone: dev-1\n  logs:\n    loki: loki\n"))
PY
plan="$(apply "$tmp/with-logs.yaml" '?dry_run=true')"
check "the plan says so, and that no pod is replaced" test "$(json "(d['pods_created'], d['pods_removed'], any('logs of every pod' in n for n in d['plan']['notes']))" <<<"$plan")" = "(0, 0, True)"
check "it is applied" test "$(json "d['applied']" <<<"$(apply "$tmp/with-logs.yaml")")" = True
settled chatter
arrived() { test "$(held "$TALKER" "len($talk_numbers) > 3")" = True; }
check "the talker's lines arrive at Loki" until_true arrived
check "the pods are the ones that ran before" test "$(ids)" = "$before"
check "lines from before the setting are not sent" test "$(held "$TALKER" "min($talk_numbers) > 3")" = True
check "none is missing in between" test "$(held "$TALKER" "(lambda n: n == list(range(n[0], n[-1] + 1)))($talk_numbers)")" = True

echo "==> 3. what a line is labelled with"
labels='sorted(set((l["project"], l["environment"], l["service"], l["pod"]) for l, _ in s))'
check "project, environment, service and pod" test "$(held "$TALKER" "$labels")" = "[('chatter', 'production', 'talker', '$talker')]"
complained() { test "$(held "$TALKER" 'sorted(set(l["stream"] for l, lines in s if any(x.startswith("complaint") for x in lines)))')" = "['stderr']"; }
check "what went to stderr is its own stream" until_true complained
check "stdout holds no complaint" test "$(held "$TALKER" 'any(x.startswith("complaint") for l, lines in s if l["stream"] == "stdout" for x in lines)')" = False
lokis_own() { test "$(held '%7Bservice%3D%22loki%22%7D' 'len(s) > 0')" = True; }
check "Loki's own lines are there as well" until_true lokis_own

echo "==> 4. a job's last words"
check "a job is started" test "$(status_of "$(api POST /v1/projects/chatter/jobs/farewell/run)")" = 200
farewell() { test "$(held '%7Bservice%3D%22farewell%22%7D' 'any("the last words of a job" in x for _, lines in s for x in lines)')" = True; }
check "its one line reaches Loki though it ended at once" until_true farewell

echo "==> 5. while Loki is away, lines wait on disk"
loki="$(field loki id)"
at_stop="$(held "$TALKER" "max($talk_numbers)")"
# The process is stopped in place, so what Loki holds is kept and only its answers stop.
check "Loki is frozen" on_host "podman pause fy-$loki"
said_so() { on_host "grep -q 'logs: cannot send to loki; lines wait on disk' $pods/$talker/logs/log.jsonl"; }
check "the talker's log says its lines are waiting" until_true said_so
sleep 12
check "Loki runs again" on_host "podman unpause fy-$loki"
caught_up() { test "$(held "$TALKER" "max($talk_numbers) > $at_stop + 12")" = True; }
check "what was written meanwhile arrives afterwards" until_true caught_up
check "with no line missing or sent twice" test "$(held "$TALKER" "(lambda n: n == list(range(n[0], n[-1] + 1)))($talk_numbers)")" = True
check "and the log says sending works again" on_host "grep -q 'logs: loki takes them again' $pods/$talker/logs/log.jsonl"
check "the talker never stopped for it" test "$(field talker restarts)" = 0

echo "==> 6. only the project's own pods may send"
loki_service="$(field loki service_address)"
check_fails "a pod cannot reach Loki's port past its supervisor" in_pod "$talker" "wget -q -T 3 -O - 'http://[$(field loki address)]:3100/ready'"
check_fails "nor without a certificate, at the supervisor's port" on_host "curl -sf -m 5 -k 'https://[$loki_service]:7443/ready'"

echo "==> 7. the setting is taken out again"
check "the spec without it is applied" test "$(json "(d['applied'], d['pods_created'])" <<<"$(apply "$(dirname "$0")/specs/logs.yaml")")" = "(True, 0)"
settled chatter
sleep 6
last="$(held "$TALKER" "max($talk_numbers)")"
sleep 8
check "no more lines are sent" test "$(held "$TALKER" "max($talk_numbers)")" = "$last"
check "and the pods are still the same" test "$(ids)" = "$before"

echo "==> 8. what a spec may not ask for"
sed 's/    loki: loki/    loki: nobody/' "$tmp/with-logs.yaml" > "$tmp/nobody.yaml"
check "logs to a service that is not there" grep -q "not a service of this project" <<<"$(apply "$tmp/nobody.yaml" '?dry_run=true')"
sed 's/    loki: loki/    loki: talker/' "$tmp/with-logs.yaml" > "$tmp/no-port.yaml"
check "logs to a service without a port" grep -q "declares no port" <<<"$(apply "$tmp/no-port.yaml" '?dry_run=true')"

finish
