#!/usr/bin/env bash
# A second kind of database, and jobs that run by the clock: Redis that keeps
# its data, and scheduled jobs that start on time, do not pile up, and stop
# when the spec no longer asks for them.
#
# Schedules have a resolution of one minute, so this scenario waits for minutes
# to pass and takes about five.
#
# Usage: dev/try-clock.sh          run and clean up
#        KEEP=1 dev/try-clock.sh   leave the containers running afterwards
set -uo pipefail
source "$(dirname "$0")/lib.sh"
trap 'cleanup; rm -rf "$tmp"' EXIT
tmp="$(mktemp -d)"
start_stack
B="http://localhost:$UI_PORT"

project() { body_of "$(api GET /v1/projects/tally)"; }
pod_of() { project | json "[p['id'] for p in d['pods'] if p['service']=='$1'][0]"; }
# inside COMMAND: runs a shell command in the app's pod and prints what it printed.
inside() {
  printf '%s' "$1" > "$tmp/command"
  docker cp -q "$tmp/command" "$host:/tmp/command"
  body_of "$(api POST "/v1/projects/tally/pods/$(pod_of app)/exec" "$OWNER" /tmp/command)" | json "d['stdout'].strip()"
}
redis() { inside "redis-cli -u \"\$REDIS_URL\" --no-auth-warning $1"; }
runs() { body_of "$(api GET /v1/projects/tally/jobs)" | json "[r for r in d['runs'] if r['job']=='$1']$2"; }
put() { curl -s -m 60 -o "$tmp/body" -w '%{http_code}' -X PUT -H "Authorization: Bearer $OWNER" --data-binary "@$1" "$B/v1/projects/tally/spec$2"; echo; cat "$tmp/body"; }

wait_until "host-a is registered" "any(h['seen'] for z in d['zones'] for h in z['hosts'])" /v1/zones || finish

echo "==> 1. what is refused"
sed 's/schedule: "\* \* \* \* \*"/schedule: "every minute"/' "$(dirname "$0")/specs/clock.yaml" > "$tmp/bad.yaml"
r="$(put "$tmp/bad.yaml" '?dry_run=true')"
check "a schedule that is none is refused in the plan"  test "$(status_of "$r")" = 422
check "with the field it is in"                         grep -q "jobs.tick.schedule" <<<"$(body_of "$r")"

echo "==> 2. Redis as a database"
check "the project is deployed" test "$(status_of "$(api PUT /v1/projects/tally/spec "$OWNER" /out/clock.yaml)")" = 200
deployed_at="$(date +%s)"
settled tally
wait_until "Redis and the app run" "d['deploy']['state']=='done' and all(p['phase']=='running' and p['health']!='unhealthy' for p in d['pods'] if p['kind']!='job')" /v1/projects/tally
check "the map shows it as a database with its engine"  test "$(project | json "[(n['kind'], n['engine'], n['version']) for n in d['graph']['nodes'] if n['name']=='counter']")" = "[('database', 'redis', '7')]"
check "it has a volume"                                 test "$(project | json "[v['database'] for v in d['volumes']]")" = "['counter']"
check "the app is given its address, on its own localhost" test "$(inside 'echo $REDIS_URL | sed "s/:[^:@]*@/:***@/"')" = "redis://default:***@localhost:10000/0"
check "and the same under the database's name"          test "$(inside 'test "$REDIS_URL" = "$COUNTER_URL" && echo same')" = same
check "it answers with the password"                    test "$(redis ping)" = PONG
check "and not without"                                 test "$(inside 'redis-cli -h localhost -p 10000 ping 2>&1 | grep -c NOAUTH')" = 1
check "a value is written"                              test "$(redis 'set greeting hello')" = OK

echo "==> 3. jobs by the clock"
check "each scheduled job says when it is due"          test "$(project | json "sorted((s['job'], s['schedule']) for s in d['schedules'])")" = "[('slow', '* * * * *'), ('tick', '* * * * *')]"
# The scheduler looks every ten seconds, so a job that is due may show a moment in the past for that long.
check "within the next minute"                          test "$(project | json "all(-15 < s['next_at'] - __import__('time').time() <= 61 for s in d['schedules'])")" = True
for _ in $(seq 1 50); do [ "$(runs tick "[0]['state']" 2>/dev/null)" = succeeded ] && break; sleep 2; done
check "the job ran when its minute came, without anyone starting it" test "$(runs tick "[0]['state']")" = succeeded
check "its run says it was the clock"                   test "$(runs tick "[0]['trigger']")" = schedule
check "it reached Redis and counted"                    test "$(redis 'get ticks')" = 1
first="$(runs tick "[0]['id']")"
for _ in $(seq 1 50); do [ "$(runs tick "[0]['id']" 2>/dev/null)" != "$first" ] && [ "$(runs tick "[0]['state']")" = succeeded ] && break; sleep 2; done
check "a minute later it ran again"                     test "$(redis 'get ticks')" = 2
check "the slow job's second turn came while its first still ran" test "$(runs slow "[0]['state']")" = running
check "and was left out: there is one run, not two"     test "$(runs slow "" | json "len(d)" 2>/dev/null || body_of "$(api GET /v1/projects/tally/jobs)" | json "len([r for r in d['runs'] if r['job']=='slow'])")" = 1
check "the audit log names the clock as who started it" test "$(body_of "$(api GET /v1/audit)" | json "'schedule' in {e['actor'] for e in d['entries'] if e['action']=='job.run'}")" = True

echo "==> 4. Redis keeps its data"
before="$(project | json "[v for v in d['volumes']][0]['snapshot_times_ms'][0]")"
counter="$(pod_of counter)"
on_host "podman kill fy-$counter >/dev/null"
sleep 3
wait_until "Redis is restarted after being killed" "all(p['phase']=='running' and p['health']=='healthy' for p in d['pods'] if p['service']=='counter')" /v1/projects/tally
for _ in $(seq 1 20); do [ "$(redis 'get greeting' 2>/dev/null)" = hello ] && break; sleep 2; done
check "what was written is still there"                 test "$(redis 'get greeting')" = hello
check "its volume has snapshots like any database's"    test -n "$before" -a "$before" != None

echo "==> 5. taking a job off the clock"
sed '/^    # Every minute, adds one/,/^      uses: \[counter\]$/d' "$(dirname "$0")/specs/clock.yaml" > "$tmp/without.yaml"
check "the spec without the counting job is accepted"   test "$(status_of "$(put "$tmp/without.yaml" '')")" = 200
settled tally
check "it is due no longer"                             test "$(project | json "[s['job'] for s in d['schedules']]")" = "['slow']"
count="$(redis 'get ticks')"
sleep 70
check "and a minute later it has not run again"         test "$(redis 'get ticks')" = "$count"

finish
