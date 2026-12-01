#!/usr/bin/env bash
# Runs inside the throwaway host container started by try-supervisor.sh.
#
# Scenario 1, a service: start a pod, check it from the host side, kill its
# container and watch it come back, stop it, and check the cleanup.
# Scenario 2, a job: run a pod that exits by itself and check its exit code
# and that its CPU and memory limits are really applied.
set -uo pipefail

state=/tmp/fyrtal-state
addr="fd00:f::10"
pod="$state/web-1"
run=/run/fyrtal/pods/web-1
failed=0

check() {
  local what="$1"
  shift
  if "$@" >/dev/null 2>&1; then
    echo "  ok    $what"
  else
    echo "  FAIL  $what"
    failed=1
  fi
}

wait_for() {
  local pattern="$1" file="$2"
  for _ in $(seq 1 60); do
    grep -q "$pattern" "$file" 2>/dev/null && return 0
    sleep 1
  done
  return 1
}

command -v ip >/dev/null || dnf -y -q install iproute >/dev/null 2>&1
command -v curl >/dev/null || dnf -y -q install curl >/dev/null 2>&1

echo "==> scenario 1: a service"
/out/fyrtal-supervisor check --spec /out/pod.json

/out/fyrtal-supervisor run --spec /out/pod.json --state-dir "$state" 2>/tmp/supervisor.err &
sup=$!
wait_for '"health": "healthy"' "$pod/status.json"

echo "-- while running"
check "status says running"               grep -q '"phase": "running"' "$pod/status.json"
check "status says healthy"               grep -q '"health": "healthy"' "$pod/status.json"
check "network namespace exists"          test -e /run/netns/fy-web-1
check "host has a route to the pod"       bash -c "ip -6 route show | grep -q '^$addr '"
check "pod answers on its own address"    bash -c "curl -sf --max-time 5 'http://[$addr]:8080/index.html' | grep -q 'hello from fyrtal pod'"
check "env file is private"               bash -c "[ \"\$(stat -c %a $run/env)\" = 600 ]"
check "env file is not in the state dir"  bash -c "! test -e $pod/env"
check "container output is in the log"    grep -q '"stream":"stdout","line":"starting httpd"' "$pod/logs/log.jsonl"
check "pull output is marked as runtime"  grep -q '"stream":"runtime"' "$pod/logs/log.jsonl"
check "never unhealthy while starting"    bash -c "! grep -q 'pod is unhealthy' $pod/logs/log.jsonl"
check "pod sees only lo and eth0"         bash -c "[ \"\$(ip -n fy-web-1 -o link | wc -l)\" = 2 ]"

echo "-- after the container is killed"
podman kill fy-web-1 >/dev/null 2>&1
wait_for '"restarts": 1' "$pod/status.json"
wait_for '"health": "healthy"' "$pod/status.json"
check "status counts one restart"         grep -q '"restarts": 1' "$pod/status.json"
check "status says running again"         grep -q '"phase": "running"' "$pod/status.json"
check "pod answers again"                 bash -c "curl -sf --max-time 5 'http://[$addr]:8080/index.html' | grep -q 'hello from fyrtal pod'"

echo "-- after stop"
kill -TERM "$sup"
wait "$sup"
code=$?
check "supervisor exited with 0"          test "$code" -eq 0
check "status says exited"                grep -q '"phase": "exited"' "$pod/status.json"
check "status health is reset"            grep -q '"health": "unknown"' "$pod/status.json"
check "network namespace is gone"         bash -c "! test -e /run/netns/fy-web-1"
check "route is gone"                     bash -c "! ip -6 route show | grep -q '^$addr '"
check "host interface is gone"            bash -c "! ip -o link | grep -q ' fy[0-9a-f]\{10\}@'"
check "container is gone"                 bash -c "! podman container exists fy-web-1"
check "env file is removed"               bash -c "! test -e $run/env"

echo "==> scenario 2: a job"
cat > /tmp/job.json <<'JSON'
{
  "id": "job-1",
  "image": "docker.io/library/busybox:1.36",
  "command": ["sh", "-c", "cat /sys/fs/cgroup/memory.max /sys/fs/cgroup/cpu.max; echo working; exit 7"],
  "network": { "address": "fd00:f::11" },
  "resources": { "cpu": 0.5, "memory_mb": 64 },
  "restart": "never"
}
JSON
/out/fyrtal-supervisor run --spec /tmp/job.json --state-dir "$state" 2>/tmp/job.err
code=$?
check "supervisor returns the job's code" test "$code" -eq 7
check "status records the exit code"      grep -q '"last_exit_code": 7' "$state/job-1/status.json"
check "status says exited"                grep -q '"phase": "exited"' "$state/job-1/status.json"
check "job output is in the log"          grep -q '"stream":"stdout","line":"working"' "$state/job-1/logs/log.jsonl"
check "memory limit is enforced (64 MB)"  grep -q '"line":"67108864"' "$state/job-1/logs/log.jsonl"
check "cpu limit is enforced (0.5)"       grep -q '"line":"50000 100000"' "$state/job-1/logs/log.jsonl"
check "job network is gone"               bash -c "! test -e /run/netns/fy-job-1"

if [ "$failed" -ne 0 ]; then
  echo
  echo "---- web-1 status.json";   cat "$pod/status.json" 2>/dev/null
  echo "---- web-1 supervisor stderr"; cat /tmp/supervisor.err
  echo "---- web-1 log.jsonl";     cat "$pod/logs/log.jsonl" 2>/dev/null
  echo "---- job-1 status.json";   cat "$state/job-1/status.json" 2>/dev/null
  echo "---- job-1 supervisor stderr"; cat /tmp/job.err
  echo "---- ip -6 route";         ip -6 route
  exit 1
fi
echo
echo "all checks passed"
