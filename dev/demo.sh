#!/usr/bin/env bash
# Starts a local installation with one demo project and leaves it running,
# so the console can be opened in a browser.
#
# Usage: dev/demo.sh        start
#        dev/demo.sh stop   remove everything it started
set -uo pipefail
STACK=fyrtal-dev
UI_PORT="${UI_PORT:-17000}"
source "$(dirname "$0")/lib.sh"

# Mail goes to a stand-in server on this machine, which writes every message to a file.
SMTP_PORT="${SMTP_PORT:-17097}"
# The demo project's Grafana, passed on to this machine.
GRAFANA_PORT="${GRAFANA_PORT:-17030}"
# A stand-in for the payment provider, so that adding a card can be tried.
MOLLIE_PORT="${MOLLIE_PORT:-17096}"
stop_mollie() { [ -f "$out/demo-mollie.pid" ] && kill "$(cat "$out/demo-mollie.pid")" 2>/dev/null; rm -f "$out/demo-mollie.pid"; }
outbox="$out/demo-mail.jsonl"
stop_mail() { [ -f "$out/demo-mail.pid" ] && kill "$(cat "$out/demo-mail.pid")" 2>/dev/null; rm -f "$out/demo-mail.pid"; }

if [ "${1-}" = stop ]; then
  stop_mail
  stop_mollie
  docker rm -f "$STACK-grafana" >/dev/null 2>&1
  cleanup
  echo "stopped"
  exit 0
fi

# Two hosts, and a domain for the hostnames services get by default.
TWO_HOSTS=1
SUBNET=fd00:d0d::/64
# As on a public installation: anyone may sign up, billing is on with a little
# credit to start with, and the seller is a company in Bulgaria.
CONTROL_ENV=(-e FYRTAL_APPS_DOMAIN=apps.fyrtal.test -e FYRTAL_SIGNUP=open -e FYRTAL_EDGE_HOSTNAME=localhost -e FYRTAL_BILLING=true -e FYRTAL_NEW_ORG_CREDIT=5
  -e "FYRTAL_INVOICE_FROM=Example Cloud EOOD
1 Vitosha Blvd, 1000 Sofia, Bulgaria
VAT number BG000000000" -e FYRTAL_SELLER_COUNTRY=BG -e FYRTAL_VAT_RATE=20
  -e "FYRTAL_SMTP_URL=smtp://host.docker.internal:$SMTP_PORT" -e "FYRTAL_MAIL_FROM=Example Cloud <hello@cloud.example>"
  -e "FYRTAL_CONSOLE_URL=http://localhost:$UI_PORT"
  -e FYRTAL_MOLLIE_KEY=test_a-key-for-the-stand-in -e "FYRTAL_MOLLIE_URL=http://host.docker.internal:$MOLLIE_PORT")
mkdir -p "$out"
stop_mail
: > "$outbox"
nohup python3 "$(dirname "$0")/smtp-stub.py" "$SMTP_PORT" "$outbox" >/dev/null 2>&1 &
echo $! > "$out/demo-mail.pid"
stop_mollie
nohup python3 "$(dirname "$0")/mollie-stub.py" "$MOLLIE_PORT" "http://localhost:$MOLLIE_PORT" >/dev/null 2>&1 &
echo $! > "$out/demo-mollie.pid"
# Left over from an earlier run, it would hold on to the demo's network.
docker rm -f "$STACK-grafana" >/dev/null 2>&1
start_stack
add_second_host
wait_until "both hosts are registered" "sum(h['seen'] for z in d['zones'] for h in z['hosts'])==2" /v1/zones

on_host 'printf %s "demo-session-key" > /tmp/secret.value'
check "a secret is set"        test "$(status_of "$(api PUT /v1/projects/shop/secrets/SESSION_KEY "$OWNER" /tmp/secret.value)")" = 200
check "the demo is deployed"   test "$(status_of "$(api PUT /v1/projects/shop/spec "$OWNER" /out/demo-shop.yaml)")" = 200
check "a second project is deployed" test "$(status_of "$(api PUT /v1/projects/blog/spec "$OWNER" /out/demo-blog.yaml)")" = 200
# Loki and Grafana are large images; pulling them the first time takes a few minutes.
for _ in 1 2 3 4; do settled shop >/dev/null && break; done
settled blog
ready="len(d['pods'])==7 and all(p['phase']=='running' for p in d['pods']) and all(p['health']=='healthy' for p in d['pods'] if p['service'] in ('loki', 'grafana'))"
for _ in 1 2 3; do
  [ "$(body_of "$(api GET /v1/projects/shop)" | json "$ready" 2>/dev/null)" = True ] && break
  wait_until "the shop's pods are running, Loki and Grafana among them" "$ready" /v1/projects/shop >/dev/null 2>&1
done
check "the shop's pods are running, Loki and Grafana among them" test "$(body_of "$(api GET /v1/projects/shop)" | json "$ready")" = True
check "Grafana is told where Loki is" test "$(status_of "$(api POST /v1/projects/shop/jobs/connect-grafana/run)")" = 200

# Grafana's public hostname only resolves inside the demo. For a browser on this
# machine its port is passed on directly, past the edge: first out of the host
# the pod runs on, then out of Docker.
cp "$(dirname "$0")/relay.py" "$out/relay.py"
grafana_host="$(body_of "$(api GET /v1/projects/shop)" | json "[p['host'] for p in d['pods'] if p['service']=='grafana'][0]")"
grafana_address="$(body_of "$(api GET /v1/projects/shop)" | json "[p['address'] for p in d['pods'] if p['service']=='grafana'][0]")"
case "$grafana_host" in host-b) grafana_on="$host_b" ;; *) grafana_on="$host" ;; esac
docker exec "$grafana_on" pkill -f relay.py >/dev/null 2>&1
docker exec -d "$grafana_on" python3 /out/relay.py 13000 "$grafana_address" 3000
docker rm -f "$STACK-grafana" >/dev/null 2>&1
docker run -d --name "$STACK-grafana" --network "$net" -p "127.0.0.1:$GRAFANA_PORT:3000" -v "$out":/out:ro \
  quay.io/podman/stable python3 /out/relay.py 3000 "$grafana_on" 13000 >/dev/null

port="$UI_PORT"
echo
echo "Console:  http://localhost:$port/"
echo "Token:    $OWNER"
echo "Signed in directly: http://localhost:$port/#token=$OWNER"
echo "Grafana:  http://localhost:$GRAFANA_PORT/explore  (the shop's logs, sent to its own Loki; try the query {service=\"worker\"})"
echo "Cards:    a stand-in plays the payment provider; sign up as a customer and add a card on the Billing tab. No money, no card number."
echo "Mail:     nothing leaves this machine; every message is a line in $outbox"
echo "          read the last one with: tail -1 $outbox | python3 -m json.tool"
echo
echo "Stop with: dev/demo.sh stop"
