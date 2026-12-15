#!/usr/bin/env bash
# Two hosts: one of them goes silent, as a machine does that lost power or its
# network. Nothing on it is stopped nicely; it just stops answering.
#
# The control plane marks it down after half a minute, takes its pods out of
# every address list, and tells the operators and the projects' people. A site
# with a pod on each host keeps answering through the other host's edge. When
# the host is heard from again, all of that is undone.
#
# Usage: dev/try-down.sh          run and clean up
#        KEEP=1 dev/try-down.sh   leave the containers running afterwards
set -uo pipefail
source "$(dirname "$0")/lib.sh"
trap 'docker unpause "$host_b" >/dev/null 2>&1; cleanup' EXIT
TWO_HOSTS=1
# Notices are kept only where they can go somewhere. Nothing listens at this
# address: what is checked is that each notice was made, once.
CONTROL_ENV=(-e "FYRTAL_SMTP_URL=smtp://127.0.0.1:1" -e "FYRTAL_MAIL_FROM=Example Cloud <hello@cloud.example>"
  -e "FYRTAL_CONSOLE_URL=http://localhost:$UI_PORT")
start_stack
add_second_host

project() { body_of "$(api GET "/v1/projects/$1")"; }
host_field() { body_of "$(api GET /v1/hosts)" | json "[h$2 for h in d['hosts'] if h['name']=='$1'][0]"; }
sql() { docker exec "$db" psql -U postgres -Atc "$1"; }
noticed() { sql "SELECT count(*) FROM notices WHERE key = '$1'"; }
audited() { body_of "$(api GET /v1/audit)" | json "[e['target'] for e in d['entries'] if e['action']=='$1']"; }
ca=/tmp/own-ca.pem
browse="curl -s -m 4 --cacert $ca --resolve 'www.shop.test:443:[::1]' https://www.shop.test/index.html"

wait_until "both hosts are registered" "sorted(h['name'] for z in d['zones'] for h in z['hosts'] if h['seen'])==['host-a', 'host-b']" /v1/zones || finish

echo "==> 1. a site with a pod on each host"
check "the site is deployed" test "$(status_of "$(api PUT /v1/projects/site/spec "$OWNER" /out/hosts-site.yaml)")" = 200
settled site
check "its two web pods are on different hosts" \
  test "$(project site | json "sorted(p['host'] for p in d['pods'] if p['service']=='web')")" = "['host-a', 'host-b']"
wait_until "the site has its certificate" "[h['certificate'] for h in d['hostnames']]==['issued']" /v1/projects/site
on_host "curl -sf -m 10 http://$control:7000/v1/public-ca -o $ca"
wait_on_host "the site answers through host-a's edge" "$browse | grep -q '^site '"
wait_on_host "from both pods" "test \"\$(for i in \$(seq 1 20); do $browse; done | sort -u | wc -l)\" = 2"
check "neither host is down" test "$(body_of "$(api GET /v1/hosts)" | json "[h['down_secs'] for h in d['hosts']]")" = "[None, None]"
check "each host says how full its filesystems are" \
  test "$(body_of "$(api GET /v1/hosts)" | json "all(len(h['disks']) >= 1 and all(0 < x['used_mb'] <= x['size_mb'] for x in h['disks']) for h in d['hosts'])")" = True

echo "==> 2. host-b goes silent while the site is in use"
docker exec -d "$host" bash -c "while true; do $browse || echo FAILED; sleep 0.25; done > /tmp/browser.log 2>&1"
sleep 3
docker pause "$host_b" >/dev/null
paused_at=$(date +%s)
wait_until "host-b is marked down" "[h['down_secs'] is not None for h in d['hosts'] if h['name']=='host-b']==[True]" /v1/hosts
echo "    marked down $(( $(date +%s) - paused_at )) seconds after it went silent"
check "host-a is not" test "$(host_field host-a "['down_secs']")" = None
wait_until "its pod shows as lost, the other still runs" \
  "sorted((p['host'], p['phase']) for p in d['pods'] if p['service']=='web')==[('host-a', 'running'), ('host-b', 'lost')]" /v1/projects/site
wait_until "host-a has taken in the new lists" "[h['in_sync'] for h in d['hosts'] if h['name']=='host-a']==[True]" /v1/hosts
sleep 2
on_host ': > /tmp/after.log; for i in $(seq 1 40); do '"$browse"' >> /tmp/after.log || echo FAILED >> /tmp/after.log; sleep 0.1; done'
check "from then on every request is answered" test "$(on_host "grep -c '^site ' /tmp/after.log")" = 40
check "all by the pod that is left" test "$(on_host "sort -u /tmp/after.log | wc -l")" = 1
on_host 'pkill -f "while true; do curl"' >/dev/null 2>&1
echo "    while it was silent and not yet marked: $(on_host "grep -c '^site ' /tmp/browser.log") requests answered, $(on_host "grep -vc '^site ' /tmp/browser.log") not"
# The client inside the project, if it is on the host that is left, has switched too.
client="$(project site | json "[(p['id'], p['host']) for p in d['pods'] if p['service']=='client'][0]")"
if grep -q "host-a" <<<"$client"; then
  id="$(sed "s/^('\([^']*\)'.*/\1/" <<<"$client")"
  check "the client inside the project gets answers" \
    test "$(on_host "tail -8 /var/lib/fyrtal/pods/$id/logs/log.jsonl | grep -c '\"line\":\"site '")" -ge 6
else
  echo "    (the client pod is on host-b itself: nothing to ask it)"
fi

echo "==> 3. who is told"
check "the operators are, once"            test "$(noticed host-down:host-b)" = 1
check "the project's people are, once"     test "$(noticed host-down:site:host-b)" = 1
check "the audit log has it, with what is gone and what is kept" \
  test "$(body_of "$(api GET /v1/audit)" | json "[(e['target'], e['detail']['projects'][0]['project'], e['detail']['projects'][0]['kept']) for e in d['entries'] if e['action']=='host.down']")" = "[('host-b', 'site', ['web'])]"
check "a new project does not go to the silent host" test "$(status_of "$(sed "s|NAME|extra|g" "$root/dev/specs/hosts-small.yaml" > "$out/down-extra.yaml"; api PUT /v1/projects/extra/spec "$OWNER" /out/down-extra.yaml)")" = 200
settled extra
check "it went to host-a" test "$(project extra | json "sorted(set(p['host'] for p in d['pods']))")" = "['host-a']"

echo "==> 4. host-b is heard from again"
docker unpause "$host_b" >/dev/null
wait_until "it is no longer down" "[h['down_secs'] for h in d['hosts'] if h['name']=='host-b']==[None]" /v1/hosts
wait_until "both web pods run" "sorted((p['host'], p['phase']) for p in d['pods'] if p['service']=='web')==[('host-a', 'running'), ('host-b', 'running')]" /v1/projects/site
wait_on_host "and both answer again" "test \"\$(for i in \$(seq 1 20); do $browse; done | sort -u | wc -l)\" = 2"
check "the operators are told"             test "$(noticed host-back:host-b)" = 1
check "the project's people too"           test "$(noticed host-back:site:host-b)" = 1
check "the audit log has it"               test "$(audited host.back)" = "['host-b']"
check "it was said to be down once only"   test "$(audited host.down)" = "['host-b']"

echo "==> 5. an edge that stops on a host that still reports"
on_host 'pkill -KILL -x fyrtal-edge'
for _ in $(seq 1 60); do [ "$(noticed edge-stopped:host-a)" = 1 ] && break; sleep 1; done
check "the operators are told"             test "$(noticed edge-stopped:host-a)" = 1
check "the host itself is not marked down" test "$(host_field host-a "['down_secs']")" = None

if [ "$failed" -ne 0 ]; then
  echo "---- control plane log"; docker logs "$control" 2>&1 | grep -i "host\|told\|watch" | tail -20
  echo "---- host-a edge table"; on_host 'head -c 1500 /var/lib/fyrtal/edge/routes.json'
fi
finish
