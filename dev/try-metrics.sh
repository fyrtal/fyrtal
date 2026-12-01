#!/usr/bin/env bash
# Metrics in the Prometheus format, for whoever asks for them and nobody else.
#
# Nothing is scraped unless the spec says so twice: a service names where its
# metrics are, and a service of the same project is allowed to collect. The
# collector then finds every such pod on a port of its own localhost, and each
# request travels to that pod's supervisor over mutual TLS.
#
# Usage: dev/try-metrics.sh          run and clean up
#        KEEP=1 dev/try-metrics.sh   leave the containers running afterwards
set -uo pipefail
source "$(dirname "$0")/lib.sh"
trap 'cleanup; rm -rf "$tmp"' EXIT
tmp="$(mktemp -d)"
start_stack

pods=/var/lib/fyrtal/pods
project() { body_of "$(api GET /v1/projects/meter)"; }
ids_of() { project | json "' '.join(sorted(p['id'] for p in d['pods'] if p['service']=='$1'))"; }
field() { project | json "[p['$2'] for p in d['pods'] if p['service']=='$1'][0]"; }
in_pod() { docker exec "$host" podman exec "fy-$1" sh -c "$2"; }
# What the collector reads from the port its supervisor serves.
ask() { in_pod "$collector" "wget -q -T 5 -O - 'http://localhost:9900$1'"; }
targets() { ask /targets | json "$1"; }

wait_until "host-a is registered" "any(h['seen'] for z in d['zones'] for h in z['hosts'])" /v1/zones || finish

echo "==> 1. a project where two services serve metrics and one collects"
check "it is deployed" test "$(status_of "$(api PUT /v1/projects/meter/spec "$OWNER" /out/metrics.yaml)")" = 200
settled meter
wait_until "all six pods run" "len(d['pods'])==6 and all(p['phase']=='running' for p in d['pods'])" /v1/projects/meter
collector="$(field collector id)"
caller="$(field caller id)"
api_pod="$(field api id)"
web_pods="$(ids_of web)"
web_one="${web_pods%% *}"
web_service="$(project | json "[p['service_address'] for p in d['pods'] if p['id']=='$web_one'][0]")"
web_identity="$(on_host "sed -n 's/.*\"identity\": \"\\(web\\.[^\"]*\\)\".*/\\1/p' $pods/$web_one/spec.json | head -1")"

echo "==> 2. the collector finds the pods to scrape"
check "it is told where to look" on_host "grep -qx 'FYRTAL_SCRAPE_URL=http://localhost:9900' /run/fyrtal/pods/$collector/env"
listed() { test "$(targets "sorted(t['labels']['pod'] for t in d)" 2>/dev/null)" = "$(python3 -c 'import sys; print(sorted(sys.argv[1:]))' $web_pods "$api_pod")"; }
for _ in $(seq 1 30); do listed && break; sleep 1; done
check "the list names both web pods and the api pod, and not the quiet one" listed
# Kept out of the checks: the shell macOS ships misreads brackets and quotes nested in "$(...)".
one_port='sorted(set(t["targets"][0] for t in d))'
own_paths='all(t["labels"]["__metrics_path__"] == "/pods/" + t["labels"]["pod"] + "/metrics" for t in d)'
check "each is a target on the collector's localhost" test "$(targets "$one_port")" = "['localhost:9900']"
check "told apart by a path of its own"               test "$(targets "$own_paths")" = True
check "with the service it belongs to as a label" \
  test "$(targets "sorted({t['labels']['service'] for t in d})")" = "['api', 'web']"

echo "==> 3. each pod's metrics, read through its supervisor"
check "the api's come from its own port and path" test "$(ask "/pods/$api_pod/metrics")" = "api_requests_total 42"
for pod in $web_pods; do
  check "web pod $pod answers for itself" test "$(ask "/pods/$pod/metrics")" = "web_up{pod=\"$pod\"} 1"
done
check_fails "a pod that serves none has none to give"  ask "/pods/$(field quiet id)/metrics"
check_fails "nor has a pod that does not exist"         ask "/pods/nobody-0000/metrics"
check "the pod's ordinary port is not what is read"     test "$(in_pod "$collector" "wget -q -T 5 -O - 'http://localhost:9900/pods/$api_pod/metrics'" | grep -c '^api$')" = 0

echo "==> 4. nobody else reads them"
check_fails "a service that is no collector has no such port" in_pod "$caller" "wget -q -T 3 -O - http://localhost:9900/targets"
check "though it reaches web as before" in_pod "$caller" 'wget -q -T 3 -O - "$WEB_URL/index.html" | grep -q hello'
check_fails "a pod cannot connect to another pod's metrics port itself" in_pod "$caller" "wget -q -T 3 -O - 'http://[$web_service]:7444/metrics'"
# From the host, with a certificate of choice, the way a supervisor would connect.
metrics_as() {  # metrics_as POD-WHOSE-CERTIFICATE-IS-USED
  on_host "curl -sf -m 5 --no-alpn --cacert $pods/$web_one/tls/ca.pem --cert $pods/$1/tls/cert.pem --key $pods/$1/tls/key.pem \
           --connect-to '$web_identity:7444:[$web_service]:7444' 'https://$web_identity:7444/metrics'"
}
check "the collector's certificate opens web's metrics"         metrics_as "$collector"
check_fails "another service of the same project is refused"    metrics_as "$caller"
check_fails "so is a caller without a certificate" \
  on_host "curl -sf -m 5 --no-alpn --cacert $pods/$web_one/tls/ca.pem --connect-to '$web_identity:7444:[$web_service]:7444' 'https://$web_identity:7444/metrics'"
sleep 1
check "web's log says who was refused" on_host "grep -q 'may read this project.s metrics' $pods/$web_one/logs/log.jsonl"

echo "==> 5. the list follows the pods"
sed 's/replicas: 2/replicas: 3/' "$(dirname "$0")/specs/metrics.yaml" > "$tmp/three.yaml"
r="$(curl -s -m 60 -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer $OWNER" -H 'Content-Type: text/plain' --data-binary "@$tmp/three.yaml" "http://localhost:$UI_PORT/v1/projects/meter/spec")"
check "web is scaled to three" test "$r" = 200
settled meter
wait_until "seven pods run" "len(d['pods'])==7 and all(p['phase']=='running' for p in d['pods'])" /v1/projects/meter
four() { test "$(targets "len(d)" 2>/dev/null)" = 4; }
for _ in $(seq 1 30); do four && break; sleep 1; done
check "the collector now lists four pods" four
check "and is the pod it was: nothing restarted it" test "$(field collector id)" = "$collector"
new="$(python3 -c 'import sys; print(" ".join(sorted(set(sys.argv[2].split()) - set(sys.argv[1].split()))))' "$web_pods" "$(ids_of web)")"
check "the new pod's metrics are there to read" test "$(ask "/pods/$new/metrics")" = "web_up{pod=\"$new\"} 1"

echo "==> 6. what a spec may not ask for"
refused() { curl -s -m 30 -X PUT -H "Authorization: Bearer $OWNER" -H 'Content-Type: text/plain' --data-binary "@$1" "http://localhost:$UI_PORT/v1/projects/meter/spec?dry_run=true"; }
sed 's|path: /metrics|path: metrics|' "$(dirname "$0")/specs/metrics.yaml" > "$tmp/bad-path.yaml"
check "a path that does not start with a slash" grep -q "metrics.path" <<<"$(refused "$tmp/bad-path.yaml")"
python3 - "$(dirname "$0")/specs/metrics.yaml" > "$tmp/clash.yaml" <<'PY'
import sys
text = open(sys.argv[1]).read()
print(text.replace("      command: [sleep, infinity]\n      scrapes: true", "      port: 9900\n      command: [sleep, infinity]\n      scrapes: true"))
PY
check "a collector whose own port is the one the metrics are served on" grep -q "scrapes" <<<"$(refused "$tmp/clash.yaml")"
python3 - "$(dirname "$0")/specs/metrics.yaml" > "$tmp/no-port.yaml" <<'PY'
import sys
text = open(sys.argv[1]).read()
print(text.replace("      command: [sleep, infinity]\n      uses: [web]", "      command: [sleep, infinity]\n      uses: [web]\n      metrics:\n        path: /metrics"))
PY
check "metrics on a service that names no port" grep -q "metrics needs a port" <<<"$(refused "$tmp/no-port.yaml")"

finish
