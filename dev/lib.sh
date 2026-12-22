# Shared by the end-to-end scenarios. Source it; do not run it.
#
# Provides a throwaway installation in Docker: PostgreSQL, the control plane and
# one privileged container that plays a host, plus helpers to call the API and
# to record checks.

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out="$root/dev/.out"
# Scenarios and the demo use different names and ports, so running the tests
# does not tear down a demo someone is looking at.
stack="${STACK:-fyrtal-test}"
net="$stack"
db="$stack-db"
control="$stack-control"
host="$stack-host"
UI_PORT="${UI_PORT:-17001}"

# Throwaway values for local scenarios only.
ENROLL=dev-enroll-token-0123456789
OWNER=dev-owner-token-0123456789
MASTER=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
failed=0

# Optional remote target mode: run a scenario against an existing installation
# instead of starting throwaway Docker containers.
TARGET="${TARGET:-}"
TARGET_INSECURE="${TARGET_INSECURE:-0}"
TARGET_CA="${TARGET_CA:-}"
ZONE="${ZONE:-}"
PROJECT="${PROJECT:-}"

is_remote() { [ -n "${TARGET:-}" ]; }

parse_target_args() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --target)    TARGET="${2:?--target requires a URL}"; shift 2 ;;
      --target=*)  TARGET="${1#*=}"; shift ;;
      --token)     FYRTAL_TOKEN="${2:?--token requires a token}"; shift 2 ;;
      --token=*)   FYRTAL_TOKEN="${1#*=}"; shift ;;
      --zone)      ZONE="${2:?--zone requires a zone name}"; shift 2 ;;
      --zone=*)    ZONE="${1#*=}"; shift ;;
      --project)   PROJECT="${2:?--project requires a project name}"; shift 2 ;;
      --project=*) PROJECT="${1#*=}"; shift ;;
      --insecure|-k) TARGET_INSECURE=1; shift ;;
      --ca)        TARGET_CA="${2:?--ca requires a file path}"; shift 2 ;;
      --ca=*)      TARGET_CA="${1#*=}"; shift ;;
      -h|--help)
        cat <<EOF
Usage: $0 [--target URL --token TOKEN [--zone ZONE] [--project NAME] [--insecure] [--ca FILE]]

Without --target (or TARGET env var), starts a throwaway Docker stack.
With --target, runs against an existing Fyrtal control plane over HTTPS/HTTP.

Environment overrides:
  TARGET           Control plane URL (e.g. https://console.example.com)
  FYRTAL_TOKEN     Bearer token with write/delete permissions on the target
  ZONE             Target zone name (auto-detected from /v1/zones if omitted)
  PROJECT          Project name to deploy (default: fyrtal-smoke-<pid> in --target mode)
  TARGET_INSECURE  Set to 1 (or pass --insecure) to skip TLS verification (e.g. staging LE)
  TARGET_CA        Path to a CA certificate bundle for curl (--ca)
  KEEP             Set to 1 to keep containers (or the smoke-test project) after exit
EOF
        exit 0
        ;;
      *)
        echo "unknown argument: $1 (try --help)" >&2
        exit 2
        ;;
    esac
  done
  TARGET="${TARGET%/}"
  if is_remote; then
    local tok="${FYRTAL_TOKEN:-${TOKEN:-}}"
    if [ -z "$tok" ]; then
      echo "error: --target requires --token <token> (or FYRTAL_TOKEN env var)" >&2
      exit 2
    fi
    OWNER="$tok"
  fi
}

cleanup() {
  if is_remote; then
    return
  fi
  if [ "${KEEP:-0}" = 1 ]; then
    echo "containers left running: $db $control $host"
    return
  fi
  docker rm -f "$host" "$host-b" "$control" "$db" >/dev/null 2>&1
  docker network rm "$net" >/dev/null 2>&1
}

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

# check_fails WHAT COMMAND...: passes when the command fails.
check_fails() {
  local what="$1"
  shift
  if "$@" >/dev/null 2>&1; then
    echo "  FAIL  $what"
    failed=1
  else
    echo "  ok    $what"
  fi
}

skip() {
  echo "  skip  $1"
}

# api METHOD PATH [TOKEN] [BODY-FILE] -> prints "<status>\n<body>"
api() {
  local method="$1" path="$2" token="${3-$OWNER}" body="${4-}"
  if is_remote; then
    local tmp code
    tmp="$(mktemp)"
    local args=(-s -m 40 -o "$tmp" -w '%{http_code}' -X "$method")
    [ "$TARGET_INSECURE" = 1 ] && args+=(-k)
    [ -n "$TARGET_CA" ] && args+=(--cacert "$TARGET_CA")
    [ -n "$token" ] && args+=(-H "Authorization: Bearer $token")
    [ -n "$body" ] && args+=(--data-binary "@$body")
    args+=("$TARGET$path")
    code="$(curl "${args[@]}" || true)"
    echo "$code"
    cat "$tmp" 2>/dev/null
    rm -f "$tmp"
    return
  fi
  local args=(-s -m 40 -o /tmp/api.body -w '%{http_code}' -X "$method" "http://$control:7000$path")
  [ -n "$token" ] && args+=(-H "Authorization: Bearer $token")
  [ -n "$body" ] && args+=(--data-binary "@$body")
  docker exec "$host" bash -c 'code=$(curl "$@"); echo "$code"; cat /tmp/api.body 2>/dev/null' _ "${args[@]}"
}
status_of() { head -1 <<<"$1"; }
body_of() { tail -n +2 <<<"$1"; }
# body_has TEXT: whether the body of the last response in $r contains TEXT.
body_has() { grep -q "$1" <<<"$(body_of "$r")"; }
# json EXPR < body: evaluates a Python expression with the parsed body as `d`.
json() { python3 -c 'import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1]))' "$1"; }
# on_host COMMAND: runs a shell command on the host.
on_host() { docker exec "$host" bash -c "$1"; }

wait_until() {
  local what="$1" expr="$2" path="$3"
  for _ in $(seq 1 90); do
    r="$(api GET "$path")"
    if [ "$(body_of "$r" | json "$expr" 2>/dev/null)" = "True" ]; then
      echo "  ok    $what"
      return 0
    fi
    sleep 1
  done
  echo "  FAIL  $what (timed out)"
  body_of "$r"
  failed=1
  return 1
}

# settled PROJECT: waits until the project's last deploy has ended.
settled() {
  for _ in $(seq 1 90); do
    case "$(body_of "$(api GET "/v1/projects/$1")" | json "(d['deploy'] or {}).get('state')" 2>/dev/null)" in
      done|failed|cancelled) return 0 ;;
    esac
    sleep 1
  done
  echo "  FAIL  the deploy of $1 did not end (timed out)"
  failed=1
  return 1
}

# wait_on_host WHAT COMMAND: waits until a shell command succeeds on the host.
wait_on_host() {
  local what="$1" cmd="$2"
  for _ in $(seq 1 60); do
    if on_host "$cmd" >/dev/null 2>&1; then
      echo "  ok    $what"
      return 0
    fi
    sleep 1
  done
  echo "  FAIL  $what (timed out)"
  failed=1
  return 1
}

# The platform CA is public. In a real installation the operator copies it to the
# host; here the host fetches it from the control plane's user API.
install_platform_ca() {
  on_host "mkdir -p /var/lib/fyrtal && curl -sf -m 10 http://$control:7000/v1/platform-ca -o /var/lib/fyrtal/platform-ca.pem"
}

# The host's volume pool: a btrfs filesystem in a file, mounted where the agent expects it.
pool=/var/lib/fyrtal/volumes
make_volume_pool() {
  on_host "mkdir -p $pool && truncate -s 4G /var/lib/fyrtal-pool.img \
           && mkfs.btrfs -q /var/lib/fyrtal-pool.img && mount -o loop /var/lib/fyrtal-pool.img $pool"
}

# Snapshots every 5 seconds and only 3 kept, so the scenarios see them come and go.
# --unlimited-volumes because this kernel refuses btrfs quotas; a real host must not use it.
start_agent() {
  docker exec -d "$host" bash -c "/out/fyrtal-agent \
      --control-url https://$control:7001 --control-ca /var/lib/fyrtal/platform-ca.pem \
      --enroll-token $ENROLL --volume-pool $pool --unlimited-volumes --snapshot-every 5 --snapshot-keep 3 \
      --name host-a --zone dev-1 --pod-prefix fd00:f::/64 \
      --supervisor /out/fyrtal-supervisor ${AGENT_ARGS-} >>/tmp/agent.log 2>&1"
}

# restart_agent: stops the agent and starts it again, with whatever AGENT_ARGS now holds.
# Supervisors and their pods keep running meanwhile, as they do when an agent is upgraded.
restart_agent() {
  on_host 'pkill -TERM -x fyrtal-agent; for _ in $(seq 1 50); do pgrep -x fyrtal-agent >/dev/null || break; sleep 0.1; done'
  start_agent
}

# The edge is a program of its own on every host. It routes by the table the agent writes.
start_edge() {
  docker exec -d "$host" bash -c "/out/fyrtal-edge --routes /var/lib/fyrtal/edge/routes.json >>/tmp/edge.log 2>&1"
}

start_control() {
  # The console is reachable from this machine only, at http://localhost:$UI_PORT.
  docker run -d --name "$control" --network "$net" -v "$out":/out:ro \
    -p "127.0.0.1:$UI_PORT:7000" \
    -e DATABASE_URL="postgres://postgres:dev@$db/postgres" \
    -e FYRTAL_ENROLL_TOKEN="$ENROLL" -e FYRTAL_BOOTSTRAP_TOKEN="$OWNER" \
    -e FYRTAL_MASTER_KEY="$MASTER" -e FYRTAL_AGENT_NAMES="$control" -e FYRTAL_CLI_DIR=/out/cli \
    ${CONTROL_ENV[@]+"${CONTROL_ENV[@]}"} \
    alpine:3 "/out/${CONTROL_BIN:-fyrtal-cloud}" >/dev/null
}

wait_for_control() {
  for _ in $(seq 1 30); do
    [ "$(status_of "$(api GET /healthz "")")" = 200 ] && return 0
    sleep 1
  done
  return 1
}

# Simulates a power cycle: everything on the host stops at once, nothing is cleaned up nicely.
reboot_host() {
  on_host 'pkill -TERM -x fyrtal-agent; pkill -KILL -x fyrtal-edge; pkill -KILL -x fyrtal-supervis; podman rm -fa >/dev/null 2>&1; ip -all netns delete; sleep 1'
}

# Builds the binaries and starts the database, the control plane, the host and its agent.
start_stack() {
  "$root/dev/build-linux.sh" || exit 1
  cp "$root"/dev/specs/*.yaml "$out/"

  echo "==> starting the database, the control plane and one host"
  docker rm -f "$host" "$control" "$db" >/dev/null 2>&1
  docker network rm "$net" >/dev/null 2>&1
  # With two hosts, the network between them carries IPv6, as a real one does.
  if [ "${TWO_HOSTS:-0}" = 1 ]; then
    # The demo sets its own range, so it and the scenarios can run side by side.
    docker network create --ipv6 --subnet "${SUBNET:-fd00:d0c::/64}" "$net" >/dev/null
  else
    docker network create "$net" >/dev/null
  fi
  docker run -d --name "$db" --network "$net" -e POSTGRES_PASSWORD=dev postgres:17-alpine >/dev/null
  for _ in $(seq 1 60); do docker exec "$db" pg_isready -U postgres >/dev/null 2>&1 && break; sleep 1; done
  sleep 1
  start_control
  docker run -d --name "$host" --network "$net" --privileged \
    --sysctl net.ipv6.conf.all.disable_ipv6=0 \
    --sysctl net.ipv6.conf.default.disable_ipv6=0 \
    -v "$out":/out:ro quay.io/podman/stable sleep infinity >/dev/null
  on_host 'for pair in ip:iproute pkill:procps-ng curl:curl nft:nftables btrfs:btrfs-progs; do
             command -v "${pair%%:*}" >/dev/null || dnf -y -q install "${pair##*:}" >/dev/null 2>&1
           done'
  wait_for_control
  install_platform_ca
  make_volume_pool
  start_agent
  start_edge
}

# A second host, host-b, with its own range of pod addresses. The two hosts
# are told how to reach each other's pods, as the provider's routing would do
# for real machines.
host_b="$stack-host-b"
on_b() { docker exec "$host_b" bash -c "$1"; }
add_second_host() {
  docker rm -f "$host_b" >/dev/null 2>&1
  docker run -d --name "$host_b" --network "$net" --privileged \
    --sysctl net.ipv6.conf.all.disable_ipv6=0 \
    --sysctl net.ipv6.conf.default.disable_ipv6=0 \
    -v "$out":/out:ro quay.io/podman/stable sleep infinity >/dev/null
  on_b 'for pair in ip:iproute pkill:procps-ng curl:curl nft:nftables; do
          command -v "${pair%%:*}" >/dev/null || dnf -y -q install "${pair##*:}" >/dev/null 2>&1
        done'
  on_b "mkdir -p /var/lib/fyrtal && curl -sf -m 10 http://$control:7000/v1/platform-ca -o /var/lib/fyrtal/platform-ca.pem"
  local a b
  a="$(on_host "ip -6 -o addr show dev eth0 scope global | awk '{print \$4}' | cut -d/ -f1 | head -1")"
  b="$(on_b "ip -6 -o addr show dev eth0 scope global | awk '{print \$4}' | cut -d/ -f1 | head -1")"
  on_host "ip -6 route replace fd00:e::/64 via $b dev eth0" || echo "  cannot route to host-b's pods (start the stack with TWO_HOSTS=1)"
  on_b "ip -6 route replace fd00:f::/64 via $a dev eth0"
  docker exec -d "$host_b" bash -c "/out/fyrtal-agent \
      --control-url https://$control:7001 --control-ca /var/lib/fyrtal/platform-ca.pem \
      --enroll-token $ENROLL --name host-b --zone dev-1 --pod-prefix fd00:e::/64 \
      --supervisor /out/fyrtal-supervisor >>/tmp/agent.log 2>&1"
  docker exec -d "$host_b" bash -c "/out/fyrtal-edge --routes /var/lib/fyrtal/edge/routes.json >>/tmp/edge.log 2>&1"
}

# agent_api CURL-OPTIONS PATH -> HTTP status from the agents' listener, verified against the platform CA.
agent_api() {
  on_host "curl -s -m 10 -o /dev/null -w '%{http_code}' --cacert /var/lib/fyrtal/platform-ca.pem $1 'https://$control:7001$2'"
}

# Prints logs when something failed, then exits with the right code.
finish() {
  if [ "$failed" -ne 0 ]; then
    echo
    if is_remote; then
      echo "---- target: $TARGET (inspect journalctl -u fyrtal-control and fyrtal-agent on your servers)"
    else
      echo "---- agent log";   docker exec "$host" tail -40 /tmp/agent.log
      echo "---- control log"; docker logs --tail 30 "$control" 2>&1
      echo "---- supervisor logs"; on_host 'tail -n 6 /var/lib/fyrtal/pods/*/supervisor.log' 2>&1 | tail -60
      echo "---- mesh log lines"; on_host 'grep -h "\"stream\":\"mesh\"" /var/lib/fyrtal/pods/*/logs/log.jsonl' 2>&1 | tail -30
    fi
    exit 1
  fi
  echo
  echo "all checks passed"
}
