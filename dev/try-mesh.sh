#!/usr/bin/env bash
# Identity and encryption between services, on a real host.
#
# Two projects share one host. Inside "shop", a client reaches a web service
# through its supervisor over mutual TLS. "intruder" is a second tenant that
# tries every way in.
#
# Usage: dev/try-mesh.sh          run and clean up
#        KEEP=1 dev/try-mesh.sh   leave the containers running afterwards
set -uo pipefail
source "$(dirname "$0")/lib.sh"
trap cleanup EXIT
start_stack

pods=/var/lib/fyrtal/pods
# pod_field PROJECT SERVICE FIELD -> the field of the project's first pod of that service
pod_field() { body_of "$(api GET "/v1/projects/$1")" | json "[p['$3'] for p in d['pods'] if p['service']=='$2'][0]"; }
# in_pod POD COMMAND: runs a shell command inside a pod's container.
in_pod() { docker exec "$host" podman exec "fy-$1" sh -c "$2"; }
client_lines() { on_host "grep -h '\"stream\":\"stdout\"' $pods/$client/logs/log.jsonl"; }

echo "==> 1. the firewall is in place before any pod runs"
wait_until "host-a is registered" "len(d['zones'])==1" /v1/zones
check "the host has the fyrtal firewall table" on_host 'nft list table inet fyrtal | grep -q "oifname \"fy\*\" drop"'

echo "==> 2. two projects on one host"
check "shop is deployed"     test "$(status_of "$(api PUT /v1/projects/shop/spec "$OWNER" /out/mesh-shop.yaml)")" = 200
check "intruder is deployed" test "$(status_of "$(api PUT /v1/projects/intruder/spec "$OWNER" /out/mesh-intruder.yaml)")" = 200
wait_until "shop runs three pods"     "len(d['pods'])==3 and all(p['phase']=='running' for p in d['pods'])" /v1/projects/shop
wait_until "intruder runs two pods"   "len(d['pods'])==2 and all(p['phase']=='running' for p in d['pods'])" /v1/projects/intruder

client="$(pod_field shop client id)"
client_service="$(pod_field shop client service_address)"
web="$(pod_field shop web id)"
web_inner="$(pod_field shop web address)"
web_service="$(pod_field shop web service_address)"
probe="$(pod_field intruder probe id)"
web_identity="$(on_host "sed -n 's/.*\"identity\": \"\\(web\\.[^\"]*\\)\".*/\\1/p' $pods/$web/spec.json | head -1")"

echo "==> 3. every pod has its own certificate"
wait_on_host "all five pods hold a certificate" "[ \"\$(ls $pods/*/tls/cert.pem | wc -l)\" = 5 ]"
check "private keys are readable by the owner only" on_host "[ \"\$(stat -c %a $pods/$web/tls/key.pem)\" = 600 ]"
check "the two projects have different CAs" on_host "! cmp -s $pods/$web/tls/ca.pem $pods/$probe/tls/ca.pem"
check "pods of one project share a CA"      on_host "cmp -s $pods/$web/tls/ca.pem $pods/$client/tls/ca.pem"
identity_ok() { grep -Eq '^web\.production\.[0-9a-f]{32}\.fyrtal\.internal$' <<<"$web_identity"; }
check "the web identity names service, environment and project" identity_ok

echo "==> 4. inside a project, services talk through their supervisors"
wait_on_host "the client receives answers from web" "grep -q '\"line\":\"web ' $pods/$client/logs/log.jsonl"
sleep 6
check "both web pods serve the client" test "$(client_lines | grep -o '"line":"web [a-z0-9-]*"' | sort -u | wc -l | tr -d ' ')" = 2
check "the client was given the address as WEB_URL, on its own localhost" on_host "grep -qx 'WEB_URL=http://localhost:10000' /run/fyrtal/pods/$client/env"
check "inside the client that port answers over IPv4 and IPv6" \
  in_pod "$client" 'wget -q -T 3 -O - http://127.0.0.1:10000/index.html | grep -q "^web " && wget -q -T 3 -O - "http://[::1]:10000/index.html" | grep -q "^web "'
check_fails "on the host nothing listens on that port" on_host "ss -H -ltn '( sport = :10000 )' | grep -q ."
check "each pod has its own hostname, not the host's" test "$(in_pod "$web" hostname)" = "$web"
check "the intruder's own services talk to each other" in_pod "$probe" 'wget -q -T 3 -O - "$OWN_URL/index.html" | grep -q "intruder own"'

echo "==> 4b. connections travel in tunnels that stay open"
# The client opens a new connection every second. Its supervisor keeps one TLS
# connection to each web pod and carries all of them inside.
web_services="$(body_of "$(api GET /v1/projects/shop)" | json "'|'.join(p['service_address'] for p in d['pods'] if p['service']=='web')")"
tunnels() { on_host "ss -H -6 -tn state established '( dport = :7443 )' | awk '{print \$3, \$4}' | grep -E '\\[($web_services)\\]:7443\$' | sort"; }
first="$(tunnels)"
before="$(client_lines | grep -c '"line":"web ')"
sleep 6
check "one tunnel per web pod"                   test "$(wc -l <<<"$first" | tr -d ' ')" = 2
check "the same tunnels are in use six seconds later" test "$(tunnels)" = "$first"
check "while several more requests went through them" test "$(( $(client_lines | grep -c '"line":"web ') - before ))" -ge 4

echo "==> 4c. many connections at once get more tunnels, and several threads carry them"
# 150 connections opened from inside the client's network and held open: 75 to
# each web pod, which is more than one tunnel is meant to carry.
docker exec -d "$host" bash -c "nsenter --net=/run/netns/fy-$client bash -c 'for i in \$(seq 1 150); do exec {fd}<>/dev/tcp/127.0.0.1/10000; done; sleep 20'"
sleep 5
check "each web pod now has two tunnels"      test "$(tunnels | wc -l | tr -d ' ')" = 4
check "requests still go through meanwhile"   in_pod "$client" 'wget -q -T 3 -O - http://127.0.0.1:10000/index.html | grep -q "^web "'
threads_of() { on_host "ls /proc/\$(cat $pods/$1/supervisor.pid)/task | wc -l"; }
check "the client's supervisor runs on several threads" test "$(threads_of "$client")" -ge 3
sleep 18
before="$(client_lines | grep -c '"line":"web ')"
sleep 4
check "after they close, the client keeps getting answers" test "$(( $(client_lines | grep -c '"line":"web ') - before ))" -ge 2

echo "==> 5. another tenant on the same host gets nowhere"
check_fails "it cannot reach the web application's own port" \
  in_pod "$probe" "wget -q -T 3 -O - 'http://[$web_inner]:8080/index.html'"
check_fails "it cannot use the client's port to web: that port exists only inside the client" \
  in_pod "$probe" "wget -q -T 3 -O - 'http://[$client_service]:10000/index.html'"
check_fails "nor does its own localhost lead there" \
  in_pod "$probe" "wget -q -T 3 -O - 'http://127.0.0.1:10000/index.html' | grep -q '^web '"
check_fails "plain HTTP to web's encrypted port gets no answer" \
  in_pod "$probe" "wget -q -T 3 -O - 'http://[$web_service]:7443/index.html'"
check "the host can still reach the application directly, as the supervisor does" \
  on_host "curl -sf -m 5 'http://[$web_inner]:8080/index.html' | grep -q '^web '"

echo "==> 5b. a pod sends only as itself"
dropped() { on_host 'nft list chain inet fyrtal prerouting' | sed -n 's/.*counter packets \([0-9]*\).*/\1/p'; }
check "nothing a pod sent so far was dropped as forged" test "$(dropped)" = 0
# As root in the pod's network, which is more than its container can do: a second
# address on its interface, and a connection from it.
on_host "ip -n fy-$probe -6 addr add fd00:f::bad:1/128 dev eth0 nodad"
on_host "ip netns exec fy-$probe curl -s -m 2 --interface fd00:f::bad:1 'http://[$web_service]:7443/'" >/dev/null 2>&1
check "packets sent under another address are dropped" test "$(dropped)" -ge 1
on_host "ip -n fy-$probe -6 addr del fd00:f::bad:1/128 dev eth0"
check "under its own address the pod still gets out" in_pod "$probe" 'wget -q -T 3 -O - "$OWN_URL/index.html" | grep -q "intruder own"'

echo "==> 5c. what a container's root may do"
status_of_pod() { in_pod "$probe" "grep '^$1:' /proc/1/status | cut -f2"; }
# chown, dac_override, fowner, fsetid, kill, setgid, setuid, net_bind_service: bits 0-7 without 2, plus 10.
check "it holds only the capabilities named for it" test "$(status_of_pod CapBnd)" = 00000000000004fb
check "no program in it can gain more"              test "$(status_of_pod NoNewPrivs)" = 1
check "it cannot open a raw socket"                 test "$(( 0x$(status_of_pod CapBnd) >> 13 & 1 ))" = 0
check "its processes are limited in number"         test "$(on_host "cat /sys/fs/cgroup\$(podman inspect --format '{{.State.CgroupPath}}' fy-$probe)/pids.max")" = 4096
check_fails "it cannot change the pod's own network" in_pod "$probe" "ip link set eth0 down"

echo "==> 6. certificates decide who gets in"
tls_get() {  # tls_get POD-WHOSE-CERTIFICATE-IS-USED CA-FILE
  # --no-alpn: curl then behaves like a peer that knows nothing about tunnels.
  on_host "curl -sf -m 5 --no-alpn --cacert $2 --cert $pods/$1/tls/cert.pem --key $pods/$1/tls/key.pem \
           --connect-to '$web_identity:7443:[$web_service]:7443' 'https://$web_identity:7443/index.html'"
}
shop_certificate() { tls_get "$client" "$pods/$client/tls/ca.pem" | grep -q '^web '; }
intruder_certificate() { tls_get "$probe" "$pods/$web/tls/ca.pem"; }
check "shop's client certificate is accepted by web" shop_certificate
check_fails "the intruder's certificate is refused by web" intruder_certificate
check_fails "no certificate at all is refused by web" \
  on_host "curl -sf -m 5 --no-alpn --cacert $pods/$web/tls/ca.pem --connect-to '$web_identity:7443:[$web_service]:7443' 'https://$web_identity:7443/index.html'"
check_fails "a service certificate cannot pose as a host to the control plane" \
  on_host "curl -sf -m 5 --cacert /var/lib/fyrtal/platform-ca.pem --cert $pods/$web/tls/cert.pem --key $pods/$web/tls/key.pem 'https://$control:7001/v1/agent/desired?generation=-1'"
check "the host's own certificate is accepted there" test "$(agent_api '--cert /var/lib/fyrtal/host-identity.pem' '/v1/agent/desired?generation=-1')" = 200
sleep 1
check "web's log records the refused connections" on_host "grep -q '\"stream\":\"mesh\",\"line\":\"refused connection' $pods/$web/logs/log.jsonl"

echo "==> 7. endpoints follow a deploy"
check "web is scaled to one replica" test "$(status_of "$(api PUT /v1/projects/shop/spec "$OWNER" /out/mesh-shop-one-web.yaml)")" = 200
wait_until "shop runs two pods" "len(d['pods'])==2 and all(p['phase']=='running' for p in d['pods'])" /v1/projects/shop
wait_on_host "the client's supervisor reloaded its endpoints" "grep -q 'certificate or endpoints reloaded' $pods/$client/logs/log.jsonl"
check "the client pod was not restarted" test "$(pod_field shop client id)" = "$client"
before="$(client_lines | wc -l)"
sleep 5
check "the client keeps receiving answers" test "$(client_lines | tail -n +$((before + 1)) | grep -c '"line":"web ')" -ge 3
check "no request fails after the change" test "$(client_lines | tail -n +$((before + 1)) | grep -c 'request failed')" = 0

echo "==> 8. after a reboot without the control plane, encryption still works"
docker stop "$control" >/dev/null
reboot_host
start_agent
wait_on_host "all four pods are back" '[ "$(podman ps -q | wc -l)" = 4 ]'
before="$(client_lines | wc -l)"
wait_on_host "the client reaches web again, with certificates from disk" \
  "[ \"\$(grep -h '\"stream\":\"stdout\"' $pods/$client/logs/log.jsonl | tail -n +$((before + 1)) | grep -c '\"line\":\"web ')\" -ge 2 ]"
check "the firewall was installed again" on_host 'nft list table inet fyrtal | grep -q "oifname \"fy\*\" drop"'
check_fails "the other tenant is still shut out" \
  in_pod "$probe" "wget -q -T 3 -O - 'http://[$web_inner]:8080/index.html'"
docker start "$control" >/dev/null
wait_for_control

finish
