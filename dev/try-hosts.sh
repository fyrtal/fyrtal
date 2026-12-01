#!/usr/bin/env bash
# Two hosts: taking one out of service without stopping what runs on it.
#
# A cordoned host keeps its projects and takes no new ones. Draining a host
# moves its projects to another host the way a deploy replaces pods: the new
# pods start there, callers switch, the old ones stop. A client inside the
# project and a browser outside it ask continuously while that happens.
#
# Usage: dev/try-hosts.sh          run and clean up
#        KEEP=1 dev/try-hosts.sh   leave the containers running afterwards
set -uo pipefail
source "$(dirname "$0")/lib.sh"
trap cleanup EXIT
TWO_HOSTS=1
start_stack
add_second_host

pods=/var/lib/fyrtal/pods
project() { body_of "$(api GET "/v1/projects/$1")"; }
hosts_of() { project "$1" | json "sorted(set(p['host'] for p in d['pods']))"; }
host_field() { body_of "$(api GET /v1/hosts)" | json "[h$2 for h in d['hosts'] if h['name']=='$1'][0]"; }
small() { sed "s|NAME|$1|g" "$root/dev/specs/hosts-small.yaml" > "$out/hosts-$1.yaml"; api PUT "/v1/projects/$1/spec" "$OWNER" "/out/hosts-$1.yaml"; }
ca=/tmp/own-ca.pem
# browse_on a|b: a request to the site through that host's edge.
browse_on() {
  local cmd="curl -s -m 5 --cacert $ca --resolve 'www.shop.test:443:[::1]' https://www.shop.test/index.html"
  if [ "$1" = a ]; then on_host "$cmd"; else on_b "$cmd"; fi
}

wait_until "both hosts are registered" "sorted(h['name'] for z in d['zones'] for h in z['hosts'] if h['seen'])==['host-a', 'host-b']" /v1/zones || finish

echo "==> 1. the hosts as an operator sees them"
r="$(api GET /v1/hosts)"
check "both are listed as active" test "$(body_of "$r" | json "[(h['name'], h['state'], h['zone']) for h in d['hosts']]")" = "[('host-a', 'active', 'dev-1'), ('host-b', 'active', 'dev-1')]"
check "with what can be sold on each" test "$(body_of "$r" | json "all(h['cpu']['sellable'] > 0 and h['memory_mb']['free'] > 0 for h in d['hosts'])")" = True
check "a viewer token cannot see them" test "$(status_of "$(api GET /v1/hosts not-a-token-0000000000)")" = 401

echo "==> 2. two projects land on the same host; one of them has a volume"
check "the site is deployed"      test "$(status_of "$(api PUT /v1/projects/site/spec "$OWNER" /out/hosts-site.yaml)")" = 200
check "the database is deployed"  test "$(status_of "$(api PUT /v1/projects/notes/spec "$OWNER" /out/db-notes.yaml)")" = 200
settled site; settled notes
check "the site runs on host-a"   test "$(hosts_of site)" = "['host-a']"
check "the database too"          test "$(hosts_of notes)" = "['host-a']"
check "host-a lists both, and which one has a volume" \
  test "$(host_field host-a "['projects']" | python3 -c "import ast,sys; print(sorted((p['name'], p['has_volumes']) for p in ast.literal_eval(sys.stdin.read())))")" = "[('notes', True), ('site', False)]"
wait_until "the site has its certificate" "[h['certificate'] for h in d['hostnames']]==['issued']" /v1/projects/site
on_host "curl -sf -m 10 http://$control:7000/v1/public-ca -o $ca"
on_b    "curl -sf -m 10 http://$control:7000/v1/public-ca -o $ca"
wait_on_host "the site answers through host-a's edge" "curl -sf -m 5 --cacert $ca --resolve 'www.shop.test:443:[::1]' https://www.shop.test/index.html | grep -q '^site '"
check "and through host-b's edge, which passes it on to host-a" grep -q '^site ' <<<"$(browse_on b)"

echo "==> 3. a cordoned host keeps its projects and takes no new ones"
check "host-a is cordoned"               test "$(status_of "$(api POST /v1/hosts/host-a/cordon)")" = 200
check "it says so"                       test "$(host_field host-a "['state']")" = cordoned
check "a new project is accepted"        test "$(status_of "$(small extra)")" = 200
settled extra
check "it went to host-b"                test "$(hosts_of extra)" = "['host-b']"
check "the site still runs on host-a"    test "$(hosts_of site)" = "['host-a']"
check "a deploy of a project already there still works" test "$(status_of "$(api PUT /v1/projects/site/spec "$OWNER" /out/hosts-site.yaml)")" = 200
check "host-a is active again"           test "$(status_of "$(api POST /v1/hosts/host-a/uncordon)")" = 200
check "an unknown action is refused"     test "$(status_of "$(api POST /v1/hosts/host-a/explode)")" = 404
check "an unknown host is refused"       test "$(status_of "$(api POST /v1/hosts/nope/cordon)")" = 404

echo "==> 4. draining host-a moves the site to host-b while it is in use"
old_client="$(project site | json "[p['id'] for p in d['pods'] if p['service']=='client'][0]")"
wait_on_host "the client gets answers" "grep -q '\"line\":\"site ' $pods/$old_client/logs/log.jsonl"
docker exec -d "$host" bash -c "while true; do curl -s -m 4 --cacert $ca --resolve 'www.shop.test:443:[::1]' https://www.shop.test/index.html || echo FAILED; sleep 0.25; done > /tmp/browser.log 2>&1"
sleep 2
r="$(api POST /v1/hosts/host-a/drain)"
check "the drain is accepted"            test "$(status_of "$r")" = 200
check "the site is being moved to host-b" test "$(body_of "$r" | json "d['moved']")" = "[{'project': 'site', 'to': 'host-b'}]"
check "the database stays, and the reason is given" \
  test "$(body_of "$r" | json "[(s['project'], 'volume' in s['why']) for s in d['stayed']]")" = "[('notes', True)]"
wait_until "meanwhile the site runs on both hosts" "sorted(set(p['host'] for p in d['pods']))==['host-a', 'host-b']" /v1/projects/site
settled site
check "the move succeeded"               test "$(project site | json "(d['deploy']['reason'], d['deploy']['state'])")" = "('move', 'done')"
wait_until "all of the site's pods are on host-b" "sorted(set(p['host'] for p in d['pods']))==['host-b'] and len(d['pods'])==3" /v1/projects/site
check "the project is recorded on host-b" test "$(project site | json "d['host']")" = host-b
wait_on_host "host-a no longer runs any of its pods" "! ip netns list | grep -q 'fy-web\\|fy-client'"
sleep 3
on_host 'pkill -f "while true; do curl"' >/dev/null 2>&1
new_client="$(project site | json "[p['id'] for p in d['pods'] if p['service']=='client'][0]")"
check "the browser got answers the whole time" test "$(on_host "grep -c '^site ' /tmp/browser.log")" -ge 20
check "not one request from outside failed"    test "$(on_host "grep -vc '^site ' /tmp/browser.log")" = 0
before="$(on_host "grep -h '\"stream\":\"stdout\"' $pods/$old_client/logs/log.jsonl")"
after="$(on_b "grep -h '\"stream\":\"stdout\"' $pods/$new_client/logs/log.jsonl")"
check "the client on host-a got answers until it was replaced" test "$(grep -c '"line":"site ' <<<"$before")" -ge 10
check "while web was already on host-b, it reached it across hosts" \
  test "$(grep '"line":"site ' <<<"$before" | sed 's/.*"line":"site \([a-z0-9-]*\)".*/\1/' | sort -u | wc -l | tr -d ' ')" -ge 3
check "the client on host-b gets answers"      test "$(grep -c '"line":"site ' <<<"$after")" -ge 5
check "not one request inside the project failed" test "$(grep -c FAILED <<<"$before$after")" = 0
check "the site still answers through host-a's edge, now passed on to host-b" grep -q '^site ' <<<"$(browse_on a)"
check "and through host-b's own edge"          grep -q '^site ' <<<"$(browse_on b)"

echo "==> 5. the drained host"
check "it is marked as draining"         test "$(host_field host-a "['state']")" = draining
check "it still holds the database"      test "$(hosts_of notes)" = "['host-a']"
wait_until "the database kept running" "all(p['phase']=='running' for p in d['pods'])" /v1/projects/notes
check "a new project does not go there"  test "$(status_of "$(small later)")" = 200
settled later
check "it went to host-b"                test "$(hosts_of later)" = "['host-b']"
check "the audit log records the drain with what moved and what stayed" \
  test "$(body_of "$(api GET /v1/audit)" | json "[(e['target'], len(e['detail']['moved']), len(e['detail']['stayed'])) for e in d['entries'] if e['action']=='host.drain']")" = "[('host-a', 1, 1)]"

echo "==> 6. a deploy needs room for old and new pods side by side"
# A service that takes more than half of what host-b has left: it fits once, not twice.
free="$(host_field host-b "['memory_mb']['free']")"
big() {
  printf 'apiVersion: fyrtal/v1alpha1\nkind: Application\nmetadata:\n  name: big\nspec:\n  zone: dev-1\n  services:\n    web:\n      image: docker.io/library/busybox:1.36\n      command: [sh, -c, "echo %s; exec sleep 3600"]\n      resources:\n        cpu: 0.1\n        memory: %sMi\n' "$1" "$2" > "$out/hosts-big.yaml"
  api PUT "/v1/projects/big/spec$3" "$OWNER" /out/hosts-big.yaml
}
check "a large project is accepted"            test "$(status_of "$(big one $((free * 6 / 10)) "")")" = 200
settled big
wait_until "it runs"                           "[p['phase'] for p in d['pods']]==['running']" /v1/projects/big
r="$(big two $((free * 6 / 10)) "")"
check "changing it is refused: no room for both versions" test "$(status_of "$r")" = 409
check "the answer says how much is missing"    body_has "old and new pods together need"
check "a plan says the same without trying"    test "$(status_of "$(big two $((free * 6 / 10)) "?dry_run=true")")" = 409
check "the running version is untouched"       test "$(project big | json "[p['phase'] for p in d['pods']]")" = "['running']"
check "a smaller version is accepted"          test "$(status_of "$(big two $((free * 2 / 10)) "")")" = 200
settled big
check "and takes over"                         test "$(project big | json "d['deploy']['state']")" = done

check "host-a can be put back"           test "$(status_of "$(api POST /v1/hosts/host-a/uncordon)")" = 200
check "it is active again"               test "$(host_field host-a "['state']")" = active

if [ "$failed" -ne 0 ]; then echo "---- host-b agent log"; docker exec "$host_b" tail -30 /tmp/agent.log; fi
finish
