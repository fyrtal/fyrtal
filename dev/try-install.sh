#!/usr/bin/env bash
# Installing, upgrading and rebooting, as an operator would do it.
#
# Two Debian machines with systemd, played by containers: one becomes the
# control plane with install/control.sh, the other a host with install/host.sh.
# The scenario then deploys a database, restarts and upgrades everything under
# it, reboots the host, and checks that the data and the pods are still there.
#
# Usage: dev/try-install.sh          run and clean up
#        KEEP=1 dev/try-install.sh   leave the containers running afterwards
set -uo pipefail
STACK=fyrtal-install
source "$(dirname "$0")/lib.sh"

loop=""
cleanup_all() {
  if [ "${KEEP:-0}" != 1 ] && [ -n "$loop" ]; then
    on_host "umount /var/lib/fyrtal/volumes; losetup -d $loop" >/dev/null 2>&1
  fi
  cleanup
}
trap cleanup_all EXIT

# SKIP_BUILD=1 uses the programs already built, for when another scenario is running.
[ "${SKIP_BUILD:-0}" = 1 ] || "$root/dev/build-linux.sh" || exit 1
cp "$root"/dev/specs/*.yaml "$out/"
docker build -q -t fyrtal-install-test "$root/dev/install-image" >/dev/null || exit 1

# A release as install/package.sh makes it, from the programs just built.
release="$out/release"
rm -rf "$release"
mkdir -p "$release/bin/cli"
cp "$out"/fyrtal-control "$out"/fyrtal-agent "$out"/fyrtal-supervisor "$out"/fyrtal-dbtool "$out"/fyrtal-edge "$release/bin/"
cp "$out"/cli/* "$release/bin/cli/"
cp "$root"/install/common.sh "$root"/install/control.sh "$root"/install/host.sh "$root"/install/upgrade.sh "$release/"

machine() {
  docker run -d --name "$1" --hostname "$1" --network "$net" --privileged --cgroupns=private \
    --tmpfs /run --tmpfs /run/lock -v "$out":/out:ro fyrtal-install-test >/dev/null
  for _ in $(seq 1 30); do
    case "$(docker exec "$1" systemctl is-system-running 2>/dev/null)" in running|degraded) break ;; esac
    sleep 1
  done
  docker exec "$1" cp -r /out/release /opt/fyrtal
}
on_control() { docker exec "$control" bash -c "$1"; }
# The API listens on the control plane's own machine only, so it is called from there.
api() {
  local method="$1" path="$2" token="${3-$OWNER}" body="${4-}"
  local args=(-s -m 40 -o /tmp/api.body -w '%{http_code}' -X "$method" "http://127.0.0.1:7000$path")
  [ -n "$token" ] && args+=(-H "Authorization: Bearer $token")
  [ -n "$body" ] && args+=(--data-binary "@$body")
  docker exec "$control" bash -c 'code=$(curl "$@"); echo "$code"; cat /tmp/api.body 2>/dev/null' _ "${args[@]}"
}
setting() { on_control "grep '^$1=' /etc/fyrtal/control.env | cut -d= -f2-"; }
project() { body_of "$(api GET /v1/projects/notes)"; }
pod_of() { project | json "[p['id'] for p in d['pods'] if p['service']=='$1'][0]"; }
rows() { docker exec "$host" podman exec "fy-$(pod_of main)" psql -U app -d app -Atc "select count(*) from notes"; }
supervisors() { on_host "pgrep -x fyrtal-supervis | sort | tr '\n' ' '"; }
containers() { on_host "podman ps -q --no-trunc | sort | tr '\n' ' '"; }

finish() {
  if [ "$failed" -ne 0 ]; then
  echo; echo "---- control.sh"; tail -20 "$out/install-control.log"
  echo "---- host.sh"; tail -20 "$out/install-host.log" 2>/dev/null
  echo "---- upgrade.sh"; tail -20 "$out/install-upgrade.log" 2>/dev/null
  echo "---- agent"; on_host "journalctl -u fyrtal-agent -t fyrtal-agent -n 40 --no-pager"
  echo "---- control"; on_control "journalctl -u fyrtal-control -n 30 --no-pager"
    exit 1
  fi
  echo
  echo "all checks passed"
}

docker rm -f "$host" "$control" >/dev/null 2>&1
docker network rm "$net" >/dev/null 2>&1
docker network create "$net" >/dev/null

echo "==> 1. the control plane on an empty machine"
machine "$control"
on_control "/opt/fyrtal/control.sh --agent-name $control --apps-domain apps.test" >"$out/install-control.log" 2>&1
check "control.sh succeeds"                         test $? = 0
check "the unit is running"                         on_control "systemctl is-active fyrtal-control"
check "and starts at boot"                          on_control "systemctl is-enabled fyrtal-control"
check "it does not run as root"                     on_control '[ "$(ps -o user= -C fyrtal-control | tr -d " ")" = fyrtal ]'
check "its settings are for root only"              on_control '[ "$(stat -c %a:%U /etc/fyrtal/control.env)" = 600:root ]'
check "it answers on its own machine"               on_control "curl -sf -m 3 http://127.0.0.1:7000/healthz"
OWNER="$(setting FYRTAL_BOOTSTRAP_TOKEN)"
ENROLL="$(setting FYRTAL_ENROLL_TOKEN)"
master="$(setting FYRTAL_MASTER_KEY)"
check "the first owner token works"                 test "$(status_of "$(api GET /v1/me)")" = 200
check "the tokens were printed for the operator"    grep -q "$ENROLL" "$out/install-control.log"
check "the command line is offered for download"    test "$(status_of "$(api GET /cli/$(ls "$out/cli" | head -1) "")")" = 200

echo "==> 2. running control.sh again changes no key"
on_control "/opt/fyrtal/control.sh --agent-name $control --apps-domain other.test" >/dev/null 2>&1
check "it succeeds"                                 test $? = 0
check "the master key is the same"                  test "$(setting FYRTAL_MASTER_KEY)" = "$master"
check "the owner token still works"                 test "$(status_of "$(api GET /v1/me)")" = 200

echo "==> 3. a host on an empty machine"
machine "$host"
check_fails "the API is not open to the network"    on_host "curl -s -m 3 http://$control:7000/healthz"
docker exec "$control" cat /etc/fyrtal/platform-ca.pem | docker exec -i "$host" bash -c 'cat >/root/platform-ca.pem'
on_host 'truncate -s 4G /var/lib/pool.img && truncate -s 1G /var/lib/other.img'
loop="$(on_host 'losetup -f --show /var/lib/pool.img')"
other="$(on_host 'losetup -f --show /var/lib/other.img')"
on_host "mkfs.ext4 -q $other" 2>/dev/null || on_host "apt-get install -y -qq e2fsprogs >/dev/null 2>&1; mkfs.ext4 -q $other"
common="--control-url https://$control:7001 --ca-file /root/platform-ca.pem --enroll-token $ENROLL --zone dev-1 --pod-prefix fd00:f::/64 --name host-a --agent-arg --unlimited-volumes"
check_fails "a disk that holds another filesystem is refused" on_host "/opt/fyrtal/host.sh $common --pool-device $other"
check "and is left as it was"                       on_host "[ \"\$(blkid -o value -s TYPE $other)\" = ext4 ]"
on_host "losetup -d $other"
check_fails "a wrong pod range is refused"          on_host "/opt/fyrtal/host.sh ${common/fd00:f::\/64/10.0.0.0\/24} --no-volumes"
on_host "/opt/fyrtal/host.sh $common --pool-device $loop" >"$out/install-host.log" 2>&1
check "host.sh succeeds"                            test $? = 0
check "the agent and the edge are running"          on_host "systemctl is-active fyrtal-agent fyrtal-edge"
check "and start at boot"                           on_host "systemctl is-enabled fyrtal-agent fyrtal-edge"
check "the pool is mounted, and will be after a reboot" on_host "mountpoint -q /var/lib/fyrtal/volumes && grep -q /var/lib/fyrtal/volumes /etc/fstab"
check "the agent's settings are for root only"      on_host '[ "$(stat -c %a:%U /etc/fyrtal/agent.env)" = 600:root ]'
check "the edge holds no privilege but low ports"   on_host 'grep -q "^CapEff:.*0000000000000400$" /proc/$(pgrep -x fyrtal-edge)/status'
wait_until "the control plane lists the host"       "[h['name'] for z in d['zones'] for h in z['hosts'] if h['seen']]==['host-a']" /v1/zones || finish

echo "==> 4. a database and an application on it"
check "the deploy is accepted"                      test "$(status_of "$(api PUT /v1/projects/notes/spec "$OWNER" /out/db-notes.yaml)")" = 200
wait_until "both pods are running"                  "len(d['pods'])==2 and all(p['phase']=='running' for p in d['pods'])" /v1/projects/notes
wait_until "the database is healthy"                "[p['health'] for p in d['pods'] if p['service']=='main']==['healthy']" /v1/projects/notes
wait_on_host "the application writes rows"          "[ \"\$(podman exec fy-$(pod_of main) psql -U app -d app -Atc 'select count(*) from notes')\" -ge 2 ]"

echo "==> 5. restarting the agent leaves the pods alone"
before_s="$(supervisors)"; before_c="$(containers)"
on_host "systemctl restart fyrtal-agent"
wait_on_host "the agent is back"                    "systemctl is-active fyrtal-agent"
sleep 5
check "the same supervisors are running"            test -n "$before_s" -a "$(supervisors)" = "$before_s"
check "and the same containers"                     test -n "$before_c" -a "$(containers)" = "$before_c"

echo "==> 6. upgrading the host and the control plane under a running project"
n="$(rows)"
on_control "/opt/fyrtal/upgrade.sh" >"$out/install-upgrade.log" 2>&1
check "the control plane is upgraded"               test $? = 0
on_host "/opt/fyrtal/upgrade.sh" >>"$out/install-upgrade.log" 2>&1
check "the host is upgraded"                        test $? = 0
check "the same supervisors are running"            test "$(supervisors)" = "$before_s"
check "and the same containers"                     test "$(containers)" = "$before_c"
check "the edge is back"                            on_host "systemctl is-active fyrtal-edge"
sleep 3
check "the application went on writing"             test "$(rows)" -gt "$n"
wait_until "the control plane still sees the pods running" "len(d['pods'])==2 and all(p['phase']=='running' for p in d['pods'])" /v1/projects/notes

echo "==> 7. the host reboots"
n="$(rows)"
db_pod="$(pod_of main)"
# Time enough for an orderly shutdown, as a real machine gets.
docker stop -t 150 "$host" >/dev/null
docker start "$host" >/dev/null
# A container has no udev to announce the disk, so the scenario mounts the pool
# where the machine's own start-up would have.
for _ in $(seq 1 30); do on_host "mount $loop /var/lib/fyrtal/volumes" >/dev/null 2>&1 && break; sleep 1; done
wait_on_host "the pool is mounted again"            "mountpoint -q /var/lib/fyrtal/volumes"
wait_on_host "the agent started by itself"          "systemctl is-active fyrtal-agent"
wait_on_host "both pods are back with nobody's help" '[ "$(podman ps -q | wc -l)" = 2 ]'
wait_until "the database is healthy again"          "[p['health'] for p in d['pods'] if p['service']=='main']==['healthy']" /v1/projects/notes
check "the rows written before the reboot are there" test "$(rows)" -ge "$n"
check "the database had been shut down properly"    on_host "grep -q 'database system was shut down at' /var/lib/fyrtal/pods/$db_pod/logs/log.jsonl"
check_fails "and did not have to recover"           on_host "grep -q 'was not properly shut down\\|was interrupted' /var/lib/fyrtal/pods/$db_pod/logs/log.jsonl"

echo "==> 8. the control plane's machine reboots"
docker restart "$control" >/dev/null
for _ in $(seq 1 60); do on_control "curl -sf -m 2 http://127.0.0.1:7000/healthz" >/dev/null 2>&1 && break; sleep 1; done
check "the control plane is back with its database" test "$(status_of "$(api GET /v1/projects/notes)")" = 200
wait_until "and sees the pods running"              "len(d['pods'])==2 and all(p['phase']=='running' for p in d['pods'])" /v1/projects/notes

finish
