#!/usr/bin/env bash
# The whole path, end to end: spec -> control plane -> agent -> supervisor -> pods.
#
# Walks through a deploy, an update, a control-plane outage with a host reboot,
# a rejected oversized project, and a delete.
#
# Usage: dev/try-skeleton.sh          run and clean up
#        KEEP=1 dev/try-skeleton.sh   leave the containers running afterwards
set -uo pipefail
source "$(dirname "$0")/lib.sh"
trap cleanup EXIT
start_stack

echo "==> 1. the host registers"
wait_until "host-a is active in zone dev-1" \
  "any(h['name']=='host-a' and h['seen'] for z in d['zones'] for h in z['hosts'])" /v1/zones
r="$(api GET /v1/zones)"
check "zone is open" test "$(body_of "$r" | json "d['zones'][0]['state']")" = open

echo "==> 2. access control"
check "no token is refused"                test "$(status_of "$(api GET /v1/projects "")")" = 401
check "a wrong token is refused"           test "$(status_of "$(api GET /v1/projects nonsense)")" = 401
check "the enrollment token cannot read projects" test "$(status_of "$(api GET /v1/projects "$ENROLL")")" = 401
check "the user API serves no agent routes" test "$(status_of "$(api GET /v1/agent/desired)")" = 404

echo "==> 2b. the channel between agent and control plane"
identity=/var/lib/fyrtal/host-identity.pem
wait_on_host "the host holds a certificate and its key" "grep -q 'BEGIN CERTIFICATE' $identity && grep -q 'PRIVATE KEY' $identity"
check "the host's key is readable by the owner only" on_host "[ \"\$(stat -c %a $identity)\" = 600 ]"
check "the agents' listener accepts the host's certificate" test "$(agent_api "--cert $identity" '/v1/agent/desired?generation=-1')" = 200
check "a caller without a certificate is refused"          test "$(agent_api '' '/v1/agent/desired?generation=-1')" = 401
check "registration without the enrollment secret is refused" \
  test "$(agent_api "-X POST -H 'Content-Type: application/json' -d '{}'" /v1/agent/register)" = 401
check_fails "the agents' listener does not speak plain HTTP" on_host "curl -sf -m 5 http://$control:7001/healthz"
check_fails "its certificate is trusted only through the platform CA" on_host "curl -sf -m 5 https://$control:7001/healthz"

echo "==> 3. an invalid spec is rejected with every problem listed"
r="$(api PUT /v1/projects/shop/spec "$OWNER" /out/shop-invalid.yaml)"
check "status is 422"                       test "$(status_of "$r")" = 422
check "three problems are listed"           test "$(body_of "$r" | json "len(d['problems'])")" = 3

echo "==> 4. first deploy"
r="$(api PUT /v1/projects/shop/spec "$OWNER" /out/shop-v1.yaml)"
check "status is 200"                       test "$(status_of "$r")" = 200
check "revision is 1"                       test "$(body_of "$r" | json "d['revision']")" = 1
check "three pods are created"              test "$(body_of "$r" | json "d['pods_created']")" = 3
check "placed on host-a"                    test "$(body_of "$r" | json "d['host']")" = host-a
check "reservation is 0.5 vCPU and 384 MB"  test "$(body_of "$r" | json "(d['reserved']['cpu'], d['reserved']['memory_mb'])")" = "(0.5, 384)"
wait_until "all three pods are running" \
  "len(d['pods'])==3 and all(p['phase']=='running' for p in d['pods'])" /v1/projects/shop
wait_until "both web pods are healthy" \
  "sum(p['health']=='healthy' for p in d['pods'] if p['service']=='web')==2" /v1/projects/shop
r="$(api GET /v1/projects/shop)"
for addr in $(body_of "$r" | json "' '.join(p['address'] for p in d['pods'] if p['service']=='web')"); do
  check "web pod answers the host at $addr" on_host "curl -sf -m 5 'http://[$addr]:8080/index.html' | grep -q 'shop v1'"
done
r="$(api PUT /v1/projects/shop/spec "$OWNER" /out/shop-v1.yaml)"
check "the same spec again changes nothing" test "$(body_of "$r" | json "d['changed']")" = False

echo "==> 4b. what the console relies on"
check "the console is served"               on_host "curl -sf -m 5 http://$control:7000/ | grep -q '<title>Fyrtal</title>'"
check "with a policy that forbids foreign scripts" on_host "curl -sI -m 5 http://$control:7000/ | grep -qi \"content-security-policy: default-src 'self'\""
check "its script and stylesheet are served" on_host "curl -sf -m 5 http://$control:7000/app.js | grep -q specEditor && curl -sf -m 5 http://$control:7000/style.css | grep -q -- '--accent'"
check "the caller can see who it is"        test "$(body_of "$(api GET /v1/me)" | json "d['role']")" = owner
r="$(api GET /v1/projects/shop)"
check "the project has a graph of its resources" test "$(body_of "$r" | json "sorted(n['name'] for n in d['graph']['nodes'])")" = "['web', 'worker']"
check "and a monthly cost"                  test "$(body_of "$r" | json "d['cost']['monthly']")" = 8.25
web_pod="$(body_of "$r" | json "[p['id'] for p in d['pods'] if p['service']=='worker'][0]")"
r="$(api GET "/v1/projects/shop/pods/$web_pod/logs?lines=50")"
check "a pod's log is fetched from its host" test "$(status_of "$r")" = 200
check "it contains the application's output" test "$(body_of "$r" | json "any(l['stream']=='stdout' and l['line']=='working' for l in d['lines'])")" = True
check "a pod of no such project has no log"  test "$(status_of "$(api GET "/v1/projects/other/pods/$web_pod/logs")")" = 404
r="$(api PUT "/v1/projects/shop/spec?dry_run=true" "$OWNER" /out/shop-v2.yaml)"
check "a plan is accepted"                  test "$(status_of "$r")" = 200
check "it says what would start and stop"   test "$(body_of "$r" | json "(sorted(d['plan']['create']), sorted(d['plan']['remove']), d['applied'])")" = "(['worker'], ['web', 'worker'], False)"
check "it says what the change costs"       test "$(body_of "$r" | json "(d['cost']['monthly'], d['cost']['previous_monthly'])")" = "(5.1, 8.25)"
r="$(api GET /v1/projects/shop)"
check "the plan changed nothing"            test "$(body_of "$r" | json "(d['revision'], len(d['pods']))")" = "(1, 3)"
check "a plan for a new project creates no project" bash -c "[ \"\$(docker exec $host curl -s -o /dev/null -w '%{http_code}' -X PUT -H 'Authorization: Bearer $OWNER' --data-binary @/out/mesh-intruder.yaml 'http://$control:7000/v1/projects/intruder/spec?dry_run=true')\" = 200 ] && [ \"\$(docker exec $host curl -s -o /dev/null -w '%{http_code}' -H 'Authorization: Bearer $OWNER' http://$control:7000/v1/projects/intruder)\" = 404 ]"
on_host 'printf %s "{\"positions\":{\"web\":{\"x\":120,\"y\":80}}}" > /tmp/layout.json'
check "a map layout is saved"               test "$(status_of "$(docker exec "$host" curl -s -o /dev/null -w '%{http_code}\n' -X PUT -H "Authorization: Bearer $OWNER" -H 'Content-Type: application/json' --data-binary @/tmp/layout.json "http://$control:7000/v1/projects/shop/layout")")" = 200
check "and read back"                       test "$(body_of "$(api GET /v1/projects/shop/layout)" | json "d['positions']['web']['x']")" = 120
check "the history lists the running revision" test "$(body_of "$(api GET /v1/projects/shop/revisions)" | json "[(r['number'], r['running']) for r in d['revisions']]")" = "[(1, True)]"
check "and returns its spec"                test "$(body_of "$(api GET /v1/projects/shop/revisions/1)" | json "'kind: Application' in d['spec']")" = True

echo "==> 5. update: one web replica instead of two, a new worker command"
r="$(api PUT /v1/projects/shop/spec "$OWNER" /out/shop-v2.yaml)"
check "revision is 2"                       test "$(body_of "$r" | json "d['revision']")" = 2
check "one pod kept, one created, two removed" test "$(body_of "$r" | json "(d['pods_kept'], d['pods_created'], d['pods_removed'])")" = "(1, 1, 2)"
wait_until "two pods are running" \
  "len(d['pods'])==2 and all(p['phase']=='running' for p in d['pods'])" /v1/projects/shop
r="$(api GET /v1/projects/shop)"
web_addr="$(body_of "$r" | json "[p['address'] for p in d['pods'] if p['service']=='web'][0]")"
wait_on_host "host runs exactly two pods" '[ "$(ls /run/netns | grep -c ^fy-)" = 2 ]'

echo "==> 6. control plane down, host reboots"
docker stop "$control" >/dev/null
reboot_host
check "nothing is running after the reboot" on_host '[ "$(ls /run/netns 2>/dev/null | grep -c ^fy-)" = 0 ]'
start_agent
wait_on_host "both pods are back without the control plane" \
  '[ "$(ls /run/netns 2>/dev/null | grep -c ^fy-)" = 2 ] && [ "$(podman ps -q | wc -l)" = 2 ]'
wait_on_host "the web pod answers again" "curl -sf -m 5 'http://[$web_addr]:8080/index.html' | grep -q 'shop v1'"
check "the agent says it restored from disk" on_host 'grep -q "restoring 2 pods from generation" /tmp/agent.log'

echo "==> 7. control plane returns"
docker start "$control" >/dev/null
wait_for_control
wait_until "fresh status arrives for both pods" \
  "len(d['pods'])==2 and all(p['phase']=='running' and p['status_age_secs'] is not None and p['status_age_secs']<10 for p in d['pods'])" /v1/projects/shop

echo "==> 8. a project that does not fit is refused"
r="$(api PUT /v1/projects/huge/spec "$OWNER" /out/huge.yaml)"
check "status is 409"                       test "$(status_of "$r")" = 409
check "the answer says what would fit"      body_has 'largest project that fits'
check "no project was created"              test "$(status_of "$(api GET /v1/projects/huge)")" = 404

echo "==> 9. delete"
check "delete is accepted"                  test "$(status_of "$(api DELETE /v1/projects/shop)")" = 200
wait_on_host "the host stopped every pod"   '[ "$(ls /run/netns 2>/dev/null | grep -c ^fy-)" = 0 ]'
check "the project is gone"                 test "$(status_of "$(api GET /v1/projects/shop)")" = 404

echo "==> 10. audit log"
r="$(api GET /v1/audit)"
actions="$(body_of "$r" | json "sorted(e['action'] for e in d['entries'])")"
check "records the registration, both deploys and the delete" \
  test "$actions" = "['host.register', 'project.apply', 'project.apply', 'project.delete']"

finish
