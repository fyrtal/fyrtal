#!/usr/bin/env bash
# Deploys that roll: jobs before the deploy, replacement without interruption,
# deploys that fail and leave the running version alone, and private images.
#
# A client asks the web service five times a second for the whole scenario.
# Every answer is on record, so "no request was lost" is counted, not assumed.
#
# Usage: dev/try-deploy.sh                                  run in Docker and clean up
#        KEEP=1 dev/try-deploy.sh                           leave Docker containers running
#        dev/try-deploy.sh --target https://console.example.com --token <token>
#                                                           verify an existing installation
set -uo pipefail
source "$(dirname "$0")/lib.sh"
parse_target_args "$@"

registry="$stack-registry"
spec_dir=""
proj=""

cleanup_all() {
  if is_remote; then
    [ -n "$spec_dir" ] && rm -rf "$spec_dir"
    if [ -n "$proj" ]; then
      if [ "${KEEP:-0}" = 1 ]; then
        echo "project left running on $TARGET: $proj"
      else
        api DELETE "/v1/projects/$proj" >/dev/null 2>&1 || true
      fi
    fi
    return
  fi
  [ "${KEEP:-0}" = 1 ] || docker rm -f "$registry" >/dev/null 2>&1
  cleanup
}
trap cleanup_all EXIT

if is_remote; then
  proj="${PROJECT:-fyrtal-smoke-$$}"
  spec_dir="$(mktemp -d)"
  echo "==> verifying $TARGET (project: $proj)"
  wait_for_control || { echo "error: $TARGET/healthz did not answer 200" >&2; exit 1; }
  wait_until "a host is registered" \
    "any(h['seen'] for z in d['zones'] for h in z['hosts'])" /v1/zones || finish
  if [ -z "$ZONE" ]; then
    ZONE="$(body_of "$(api GET /v1/zones)" | json "next(z['name'] for z in d['zones'] if any(h['seen'] for h in z['hosts']))" 2>/dev/null)"
    if [ -z "$ZONE" ]; then
      echo "error: no zone with a seen host found; pass --zone <zone>" >&2
      exit 1
    fi
  fi
  echo "==> using zone: $ZONE"
  for f in "$root"/dev/specs/deploy-*.yaml; do
    sed "s/^  name: store$/  name: $proj/; s/^  zone: dev-1$/  zone: $ZONE/" "$f" > "$spec_dir/$(basename "$f")"
  done
else
  proj="${PROJECT:-store}"
  spec_dir="/out"
  # A step of a deploy gives up after 25 seconds here, so the failures below are quick.
  CONTROL_ENV=(-e FYRTAL_ROLLOUT_TIMEOUT=25)
  start_stack
fi

pods=/var/lib/fyrtal/pods
project() { body_of "$(api GET "/v1/projects/${1:-$proj}")"; }
pod_ids() { project | json "' '.join(sorted(p['id'] for p in d['pods'] if p['service']=='$1'))"; }
deploy_field() { project "${2:-$proj}" | json "d['deploy']['$1']"; }
apply() { api PUT "/v1/projects/$proj/spec$2" "$OWNER" "$spec_dir/deploy-$1.yaml"; }
sql() { docker exec "$host" podman exec "fy-$(pod_ids main)" psql -U app -d app -Atc "$1"; }
latest_job_log() {
  local jp
  jp="$(project | json "d['jobs'][0]['pod']")"
  body_of "$(api GET "/v1/projects/$proj/pods/$jp/logs")"
}
if is_remote; then
  client_log() {
    body_of "$(api GET "/v1/projects/$proj/pods/$(pod_ids client)/logs?lines=5000")" \
      | python3 -c 'import json,sys; d=json.load(sys.stdin); [print(l.get("line","")) for l in d.get("lines",[]) if l.get("stream")=="stdout"]' 2>/dev/null
  }
  answers() { client_log | grep -c "^$1"; }
  serving() { client_log | tail -1 | sed -n 's/^\(web v[0-9]*\).*/\1/p'; }
  wait_for_client() {
    for _ in $(seq 1 60); do
      if client_log | grep -q "^web v1 "; then
        echo "  ok    the client gets answers from web"
        return 0
      fi
      sleep 1
    done
    echo "  FAIL  the client gets answers from web (timed out)"
    failed=1
    return 1
  }
else
  client_log() { on_host "grep -h '\"stream\":\"stdout\"' $pods/$(pod_ids client)/logs/log.1.jsonl $pods/$(pod_ids client)/logs/log.jsonl 2>/dev/null"; }
  answers() { client_log | grep -c "\"line\":\"$1"; }
  # What web answers right now, as the client sees it.
  serving() { client_log | tail -1 | sed 's/.*"line":"\(web v[0-9]*\).*/\1/'; }
  wait_for_client() {
    wait_on_host "the client gets answers from web" "grep -q '\"line\":\"web v1 ' $pods/$(pod_ids client)/logs/log.jsonl"
  }
fi

if ! is_remote; then
  wait_until "host-a is registered with a volume pool" \
    "any(h['seen'] for z in d['zones'] for h in z['hosts'])" /v1/zones || finish
fi

echo "==> 1. the first deploy: database, then the job, then the services"
r="$(apply v1 '?dry_run=true')"
check "the plan names the job"             test "$(body_of "$r" | json "d['plan']['jobs']")" = "['migrate']"
check "the plan says the job comes first"  grep -q 'job migrate runs first; if it fails, nothing is replaced' <<<"$(body_of "$r")"
check "planning started nothing"           test "$(status_of "$(api GET "/v1/projects/$proj")")" = 404
check "the deploy is accepted"             test "$(status_of "$(apply v1 '')")" = 200
settled "$proj"
check "the deploy succeeded"               test "$(deploy_field state)" = done
if is_remote; then
  check "the migration ran against the database" grep -q 'migrated to v1' <<<"$(latest_job_log)"
else
  check "the migration ran against the database" test "$(sql 'select version from migrations')" = v1
fi
check "the job's run is on record as succeeded" \
  test "$(project | json "[(j['job'], j['state'], j['exit_code'], j['trigger']) for j in d['jobs']]")" = "[('migrate', 'succeeded', 0, 'deploy')]"
check "its pod is gone"                    test "$(project | json "[p['kind'] for p in d['pods']].count('job')")" = 0
events="$(project | json "' | '.join(e['text'] for e in d['deploy']['events'])")"
order_ok() { grep -Eq 'database main: starting.*database main: the new pods are healthy.*job migrate started.*job migrate finished.*service web: starting 2 new pods.*service web: the new pods are healthy.*service client.*the deploy is complete' <<<"$events"; }
check "the steps happened in order: database, job, web, then the client that uses web" order_ok
job_pod="$(project | json "d['jobs'][0]['pod']")"
r="$(api GET "/v1/projects/$proj/pods/$job_pod/logs")"
check "the finished job's log can still be read" grep -q 'migrated to v1' <<<"$(body_of "$r")"
wait_for_client
check "web is healthy by its HTTP check"   test "$(project | json "sorted(set(p['health'] for p in d['pods'] if p['service']=='web'))")" = "['healthy']"

echo "==> 2. a new version replaces the old one without losing a request"
old_web="$(pod_ids web)"
client="$(pod_ids client)"
check "the deploy is accepted"             test "$(status_of "$(apply v2 '')")" = 200
check "another deploy meanwhile is refused" test "$(status_of "$(apply v1 '')")" = 409
# While the new pods start, the old ones are all that is in use.
wait_until "old and new web pods run side by side" \
  "len([p for p in d['pods'] if p['service']=='web'])==4" "/v1/projects/$proj"
check "the pods that start are not in use yet" \
  test "$(project | json "sorted(set(p['state'] for p in d['pods'] if p['service']=='web'))")" = "['active', 'starting']"
settled "$proj"
check "the deploy succeeded"               test "$(deploy_field state)" = done
if is_remote; then
  check "the migration for v2 ran first"   grep -q 'migrated to v2' <<<"$(latest_job_log)"
else
  check "the migration for v2 ran first"   test "$(sql 'select count(*) from migrations')" = 2
fi
wait_until "only the two new web pods are left" \
  "len([p for p in d['pods'] if p['service']=='web'])==2 and all(p['state']=='active' for p in d['pods'])" "/v1/projects/$proj"
check "they are different pods"            test "$(pod_ids web)" != "$old_web"
check "the client was not restarted"       test "$(pod_ids client)" = "$client"
if is_remote; then
  skip "the old pods' networks are gone (host check; skipped in --target mode)"
else
  wait_on_host "the old pods' networks are gone" "! ip netns list | grep -q 'fy-${old_web%% *}'"
fi
sleep 2
check "the client saw version 1"           test "$(answers 'web v1')" -ge 5
check "the client sees version 2"          test "$(answers 'web v2')" -ge 5
check "and not one of its requests failed" test "$(answers FAILED)" = 0
check "it now gets version 2 only"         test "$(serving)" = "web v2"

echo "==> 3. a job that fails stops the deploy before anything is replaced"
web_now="$(pod_ids web)"
check "the deploy is accepted"             test "$(status_of "$(apply bad-job '')")" = 200
settled "$proj"
check "the deploy failed"                  test "$(deploy_field state)" = failed
check "it says which job and how"          grep -q 'job migrate failed: it exited with code 3; nothing was replaced' <<<"$(deploy_field message)"
check "the web pods are the same"          test "$(pod_ids web)" = "$web_now"
check "nothing is left starting or leaving" \
  test "$(project | json "sorted(set((p['state'], p['leaving']) for p in d['pods']))")" = "[('active', False)]"
check "the failed run is on record"        test "$(project | json "[(j['state'], j['exit_code']) for j in d['jobs']]")" = "[('failed', 3)]"
check "the client still gets version 2"    test "$(serving)" = "web v2"

echo "==> 4. a version that never becomes healthy never takes over"
if is_remote; then
  skip "never-healthy timeout check (server rollout timeout defaults to 300-600s; skipped in --target mode)"
else
  check "the deploy is accepted"             test "$(status_of "$(apply never-healthy '')")" = 200
  wait_until "the new pods are started next to the old ones" \
    "len([p for p in d['pods'] if p['service']=='web' and p['state']=='starting'])==2" "/v1/projects/$proj"
  settled "$proj"
  check "the deploy failed"                  test "$(deploy_field state)" = failed
  check "it says the pods did not become healthy" grep -q 'service web: the new pods did not become healthy within 25 seconds' <<<"$(deploy_field message)"
  check "the web pods are the same"          test "$(pod_ids web)" = "$web_now"
  wait_until "the pods that never became healthy are gone" "len(d['pods'])==4" "/v1/projects/$proj"
  check "the client still gets version 2"    test "$(serving)" = "web v2"
fi

echo "==> 5. a version that keeps exiting is given up on early"
started="$(date +%s)"
check "the deploy is accepted"             test "$(status_of "$(apply crashing '')")" = 200
settled "$proj"
check "the deploy failed"                  test "$(deploy_field state)" = failed
check "it says the container keeps exiting" grep -q 'keeps exiting (last exit code 7)' <<<"$(deploy_field message)"
if is_remote; then
  check "it gave up quickly without waiting for rollout timeout" test "$(( $(date +%s) - started ))" -lt 60
else
  check "it did not wait for the full 25 seconds per step" test "$(( $(date +%s) - started ))" -lt 24
fi
check "the web pods are the same"          test "$(pod_ids web)" = "$web_now"

echo "==> 6. applying the same spec again is a new attempt; a deploy can be cancelled"
check "the same spec is accepted again"    test "$(status_of "$(apply crashing '')")" = 200
check "it is a retry of the same revision" test "$(deploy_field reason)" = retry
wait_until "the deploy is at the services" "d['deploy']['phase']=='services'" "/v1/projects/$proj"
check "it can be cancelled"                test "$(status_of "$(api POST "/v1/projects/$proj/deploys/cancel")")" = 200
check "it is recorded as cancelled"        test "$(deploy_field state)" = cancelled
check "cancelling again is refused"        test "$(status_of "$(api POST "/v1/projects/$proj/deploys/cancel")")" = 409
check "the web pods are the same"          test "$(pod_ids web)" = "$web_now"
if is_remote; then
  expected_history="['cancelled', 'failed', 'failed', 'done', 'done']"
else
  expected_history="['cancelled', 'failed', 'failed', 'failed', 'done', 'done']"
fi
check "the history lists every deploy"     test "$(body_of "$(api GET "/v1/projects/$proj/deploys")" | json "[x['state'] for x in d['deploys']]")" = "$expected_history"

echo "==> 7. back to a good version, with one replica less"
check "the deploy is accepted"             test "$(status_of "$(apply smaller '')")" = 200
settled "$proj"
check "the deploy succeeded"               test "$(deploy_field state)" = done
wait_until "one web pod is left" "len([p for p in d['pods'] if p['service']=='web'])==1" "/v1/projects/$proj"
check "it is one of the two that were running" grep -q "$(pod_ids web)" <<<"$web_now"
sleep 2
check "through all of this the client lost no request" test "$(answers FAILED)" = 0

echo "==> 7b. an application that stops answering is restarted"
if is_remote; then
  skip "health-check restart (requires host container exec; skipped in --target mode)"
else
  web="$(pod_ids web)"
  before="$(project | json "[p['restarts'] for p in d['pods'] if p['id']=='$web'][0]")"
  # The application keeps running but no longer has anything to answer with.
  docker exec "$host" podman exec "fy-$web" rm /tmp/index.html
  wait_until "the pod is found unhealthy"    "[p['health'] for p in d['pods'] if p['id']=='$web']==['unhealthy']" "/v1/projects/$proj"
  check "it is not restarted at once"        test "$(project | json "[p['restarts'] for p in d['pods'] if p['id']=='$web'][0]")" = "$before"
  wait_until "after a minute it is restarted" "[p['restarts'] for p in d['pods'] if p['id']=='$web']==[$before+1]" "/v1/projects/$proj"
  wait_until "and healthy again"             "[p['health'] for p in d['pods'] if p['id']=='$web']==['healthy']" "/v1/projects/$proj"
  check "the pod says why it was restarted"  grep -q "failing its health check" <<<"$(project | json "[p['last_exit_reason'] for p in d['pods'] if p['id']=='$web'][0]")"
  sleep 3
  check "the client gets answers again"      grep -q "^web v" <<<"$(serving)"
fi

echo "==> 8. a job started by hand"
r="$(api POST "/v1/projects/$proj/jobs/migrate/run")"
check "the run is accepted"                test "$(status_of "$r")" = 200
check "a second run meanwhile is refused"  test "$(status_of "$(api POST "/v1/projects/$proj/jobs/migrate/run")")" = 409
wait_until "it succeeds" "[(j['state'], j['trigger']) for j in d['jobs']]==[('succeeded', 'manual')]" "/v1/projects/$proj"
if is_remote; then
  check "it ran against the database"      grep -q 'migrated to v6' <<<"$(latest_job_log)"
  expected_runs=7
else
  check "it ran against the database"      test "$(sql "select count(*) from migrations where version = 'v6'")" = 2
  expected_runs=8
fi
check "a job that is not in the spec is refused" test "$(status_of "$(api POST "/v1/projects/$proj/jobs/nope/run")")" = 404
check "every run is listed"                test "$(body_of "$(api GET "/v1/projects/$proj/jobs")" | json "len(d['runs'])")" = "$expected_runs"

echo "==> 9. a private image needs the project's own credentials"
if is_remote; then
  skip "private registry checks (requires local Docker registry; skipped in --target mode)"
  finish
  exit 0
fi
htpasswd="$(docker run --rm --entrypoint htpasswd httpd:2-alpine -Bbn acme registry-token-123 2>/dev/null)"
printf '%s\n' "$htpasswd" > "$out/htpasswd"
docker rm -f "$registry" >/dev/null 2>&1
docker run -d --name "$registry" --network "$net" -v "$out":/auth:ro \
  -e REGISTRY_AUTH=htpasswd -e REGISTRY_AUTH_HTPASSWD_REALM=dev -e REGISTRY_AUTH_HTPASSWD_PATH=/auth/htpasswd \
  registry:2 >/dev/null
# This registry speaks plain HTTP; a real one does not need the next line.
on_host "printf '[[registry]]\nlocation = \"$registry:5000\"\ninsecure = true\n' > /etc/containers/registries.conf.d/dev-registry.conf"
image="$registry:5000/acme/app:1"
pushed() { on_host "podman tag docker.io/library/busybox:1.36 $image && podman push -q --creds acme:registry-token-123 $image"; }
for _ in 1 2 3 4 5; do pushed >/dev/null 2>&1 && break; sleep 1; done
check "the image is in the registry, and on the host too" on_host "podman image exists $image"
check_fails "the registry gives it to nobody without a login" on_host "podman pull -q $image --authfile /dev/null"
for p in tenant-a tenant-b; do sed "s|PROJECT|$p|; s|REGISTRY|$registry:5000|" "$root/dev/specs/private-app.yaml" > "$out/private-$p.yaml"; done

check "tenant-a deploys without credentials" test "$(status_of "$(api PUT /v1/projects/tenant-a/spec "$OWNER" /out/private-tenant-a.yaml)")" = 200
settled tenant-a
check "the deploy fails"                    test "$(deploy_field state tenant-a)" = failed
check "because the image could not be pulled" grep -q "could not start: pulling $image failed" <<<"$(deploy_field message tenant-a)"
on_host 'printf "{\"username\":\"acme\",\"password\":\"registry-token-123\"}" > /tmp/registry.json'
r="$(api PUT "/v1/projects/tenant-a/registries/$registry:5000" "$OWNER" /tmp/registry.json)"
check "credentials for the registry are accepted" test "$(status_of "$r")" = 200
r="$(api GET /v1/projects/tenant-a/registries)"
check "the list shows the registry and the user name" test "$(body_of "$r" | json "[(x['server'], x['username']) for x in d['registries']]")" = "[('$registry:5000', 'acme')]"
check_fails "and never the password"        grep -q registry-token-123 <<<"$(body_of "$r")"
check "the same spec is applied again"      test "$(status_of "$(api PUT /v1/projects/tenant-a/spec "$OWNER" /out/private-tenant-a.yaml)")" = 200
settled tenant-a
check "now the deploy succeeds"             test "$(deploy_field state tenant-a)" = done
a_pod="$(project tenant-a | json "d['pods'][0]['id']")"
check "the application runs from the private image" on_host "curl -sf -m 5 'http://[$(project tenant-a | json "d['pods'][0]['address']")]:8080/index.html' | grep -q 'private app'"
check_fails "the password is not in the host's state directory" on_host "grep -rqs registry-token-123 /var/lib/fyrtal --exclude-dir=volumes"
check_fails "nor left under /run after the download" on_host "grep -rqs 'registry-token-123\\|$(printf 'acme:registry-token-123' | base64)' /run/fyrtal"
# The text is read from a file, so the search itself does not put it on a command line.
docker exec -i "$host" bash -c 'cat > /tmp/needle' <<<"registry-token-123"
check_fails "nor on any command line"       on_host 'cat /proc/[0-9]*/cmdline 2>/dev/null | tr "\0" " " | grep -qFf /tmp/needle'
check_fails "nor in the audit log"          grep -q registry-token-123 <<<"$(body_of "$(api GET /v1/audit)")"

# The image is now on the host. Another project must still prove it may have it.
check "tenant-b deploys the same image without credentials" test "$(status_of "$(api PUT /v1/projects/tenant-b/spec "$OWNER" /out/private-tenant-b.yaml)")" = 200
settled tenant-b
check "its deploy fails although the image is on the host" test "$(deploy_field state tenant-b)" = failed
check "tenant-a is not affected"            test "$(project tenant-a | json "[(p['id'], p['phase']) for p in d['pods']]")" = "[('$a_pod', 'running')]"

finish
