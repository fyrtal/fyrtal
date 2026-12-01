#!/usr/bin/env bash
# What can be learned about a running pod without touching its image: what it
# uses, what flows through its connections, why it ended, and what a command
# run inside it prints.
#
# Usage: dev/try-observe.sh          run and clean up
#        KEEP=1 dev/try-observe.sh   leave the containers running afterwards
set -uo pipefail
source "$(dirname "$0")/lib.sh"
trap cleanup EXIT
start_stack

project() { body_of "$(api GET /v1/projects/watch)"; }
pod_of() { project | json "[p['id'] for p in d['pods'] if p['service']=='$1'][0]"; }
# usage SERVICE EXPR: evaluates EXPR with `u` as the usage of the service's pod and `p` as the pod.
usage() { project | json "[($2) for p in d['pods'] if p['service']=='$1' for u in [p['usage'] or {}]][0]"; }
# flow FROM TO EXPR: evaluates EXPR with `f` as what flows from FROM to TO.
flow() { project | json "[($3) for f in d['flows'] if f['from']=='$1' and f['to']=='$2'][0]"; }

wait_until "host-a is registered" "any(h['seen'] for z in d['zones'] for h in z['hosts'])" /v1/zones || finish

echo "==> 1. what pods use"
check "the project is deployed" test "$(status_of "$(api PUT /v1/projects/watch/spec "$OWNER" /out/observe.yaml)")" = 200
settled watch
wait_until "every pod reports what it uses" "all((p['usage'] or {}).get('memory_mb', 0) > 0 for p in d['pods'])" /v1/projects/watch
sleep 12
check "the burner uses about the fifth of a core it may have" test "$(usage burner "0.12 < u['cpu'] < 0.3")" = True
check "and is held back most of the time"                   test "$(usage burner "u['cpu_throttled'] > 0.4")" = True
check "web uses next to nothing"                            test "$(usage web "u['cpu'] < 0.1")" = True
check "memory is reported in megabytes, below the limit"    test "$(usage web "0 < u['memory_mb'] < 128")" = True
check "each pod comes with its own limits to compare with"  test "$(usage burner "(p['resources']['cpu'], p['resources']['memory_mb'])")" = "(0.2, 128)"

echo "==> 2. what flows through the connections"
check "the client's connection to web carries traffic"      test "$(flow client web "f['sent_bps'] > 100 and f['received_bps'] > 100")" = True
check "at about ten new connections a second"               test "$(flow client web "3 < f['opened_per_sec'] < 20")" = True
check "none of them failed"                                 test "$(flow client web "f['failed']")" = 0
client="$(pod_of client)"
check "the pod itself reports totals per dependency" \
  test "$(project | json "[p['traffic']['uses']['web']['opened'] > 50 for p in d['pods'] if p['id']=='$client'][0]")" = True
check "web counts the same traffic as arriving" \
  test "$(project | json "[p['traffic']['inbound']['bytes_to_app'] > 1000 for p in d['pods'] if p['service']=='web'][0]")" = True

echo "==> 3. a short history"
sleep 12
r="$(api GET "/v1/projects/watch/pods/$(pod_of burner)/metrics")"
check "the last minutes of the burner are kept"             test "$(body_of "$r" | json "len(d['samples']) >= 2")" = True
check "ten seconds apart"                                   test "$(body_of "$r" | json "8 < d['samples'][-1]['at'] - d['samples'][-2]['at'] < 16")" = True
check "with its CPU use in them"                            test "$(body_of "$r" | json "d['samples'][-1]['cpu'] > 0.1")" = True
check "and its limits"                                      test "$(body_of "$r" | json "d['limits']['cpu']")" = 0.2
check "another project's pod is not found" test "$(body_of "$(api GET "/v1/projects/watch/pods/nope/metrics")" | json "len(d['samples'])")" = 0

echo "==> 4. why a container ended"
wait_until "the hog was killed for memory, and the reason is given in words" \
  "['more memory than its limit' in (p['last_exit_reason'] or '') for p in d['pods'] if p['service']=='hog']==[True]" /v1/projects/watch
check "its exit code is still there"                        test "$(project | json "[p['last_exit_code'] for p in d['pods'] if p['service']=='hog'][0]")" = 137
check "it was started again"                                test "$(project | json "[p['restarts'] >= 1 for p in d['pods'] if p['service']=='hog'][0]")" = True
check "a pod that runs fine has no such reason"             test "$(project | json "[p['last_exit_reason'] for p in d['pods'] if p['service']=='web'][0]")" = None

echo "==> 5. a command inside a pod"
web="$(pod_of web)"
run() { on_host "printf '%s' '$1' > /tmp/command"; api POST "/v1/projects/watch/pods/$web/exec" "$OWNER" /tmp/command; }
r="$(run 'hostname; cat /tmp/index.html')"
check "the command is accepted"                             test "$(status_of "$r")" = 200
check "it ran inside that pod"                              test "$(body_of "$r" | json "d['stdout']")" = "$web
hello from web"
check "and ended with code 0"                               test "$(body_of "$r" | json "d['exit_code']")" = 0
r="$(run 'echo oops >&2; exit 3')"
check "errors and the exit code come back too"              test "$(body_of "$r" | json "(d['stderr'].strip(), d['exit_code'])")" = "('oops', 3)"
check "an empty command is refused"                         test "$(status_of "$(run '')")" = 422
on_host "printf 'true' > /tmp/command"
check "a pod that does not exist is not found" \
  test "$(status_of "$(api POST /v1/projects/watch/pods/nope-0000000000/exec "$OWNER" /tmp/command)")" = 404
check "without an owner's token it is refused" \
  test "$(status_of "$(api POST "/v1/projects/watch/pods/$web/exec" not-a-token-00000000 /tmp/command)")" = 401
check "every command is in the audit log" \
  test "$(body_of "$(api GET /v1/audit)" | json "[e['detail']['command'] for e in d['entries'] if e['action']=='pod.exec'][-1]")" = "hostname; cat /tmp/index.html"

echo "==> a terminal in the pod"
# The console's port is published on this machine, so the check connects the way a browser does.
term() { node "$(dirname "$0")/terminal-check.mjs" "http://localhost:$UI_PORT" "$1" watch "$2" "${3-}"; }
t="$(term "$OWNER" "$web")"
check "a terminal opens and what is typed runs in the pod"  test "$(json "d['opened']" <<<"$t")" = True
check "it is a real terminal of the size asked for"         test "$(json "d['size']" <<<"$t")" = 30x100
check "it follows the window when that changes"             test "$(json "d['resized']" <<<"$t")" = 43x132
check "Ctrl-C interrupts what runs in it"                   test "$(json "d['interrupt']" <<<"$t")" = 130
check "the shell's end is reported with its exit code"      test "$(json "d['exit']['code']" <<<"$t")" = 5
check "a ticket works once"                                 test "$(json "d['second_use']" <<<"$t")" = refused
check "opening one is written to the audit log" \
  test "$(body_of "$(api GET /v1/audit)" | json "[e['target'] for e in d['entries'] if e['action']=='pod.terminal'][-1]")" = "watch/$web"
check "a pod that does not exist has no terminal"           test "$(json "d['ticket_status']" <<<"$(term "$OWNER" nope-0000000000)")" = 404
check "a terminal needs a token"                            test "$(json "d['ticket_status']" <<<"$(term not-a-token-00000000 "$web")")" = 401
t="$(term "$OWNER" "$web" leave)"
check "a second terminal opens after the first"             test "$(json "d['opened']" <<<"$t")" = True
sleep 6
check "leaving ends the shell and what it started"          test -z "$(on_host "pgrep -f 'sleep 4242'" || true)"
check "nothing stays attached to the pod on the host"       test -z "$(on_host "pgrep -f 'podman exec -it'" || true)"

finish
