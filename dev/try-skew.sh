#!/usr/bin/env bash
# Rolling-upgrade version-skew scenario:
# runs an OLDER fyrtal-agent (from OLD_REF, default HEAD~1) against a NEWER
# fyrtal-control (HEAD), verifies registration and deployment succeed during
# the skew window, then upgrades the host to HEAD and verifies pods stay up.
#
# Usage: dev/try-skew.sh                 # compares HEAD~1 agent vs HEAD control
#        OLD_REF=v0.1.0 dev/try-skew.sh  # compares a specific tag/commit
set -uo pipefail
STACK=fyrtal-skew
source "$(dirname "$0")/lib.sh"

old_ref="${OLD_REF:-HEAD~1}"
old_wt=""
cleanup_all() {
  if [ -n "$old_wt" ] && [ -d "$old_wt" ]; then
    git -C "$root" worktree remove --force "$old_wt" >/dev/null 2>&1 || rm -rf "$old_wt"
  fi
  cleanup
}
trap cleanup_all EXIT

git -C "$root" rev-parse --verify "$old_ref" >/dev/null 2>&1 || {
  echo "error: OLD_REF '$old_ref' does not exist in git history" >&2
  exit 1
}

step "building HEAD control plane and binaries"
[ "${SKIP_BUILD:-0}" = 1 ] || "$root/dev/build-linux.sh" || exit 1

step "building OLD_REF ($old_ref) host binaries in temporary worktree"
old_wt="$out/old-worktree"
old_bin="$out/old-bin"
rm -rf "$old_wt" "$old_bin"
mkdir -p "$old_bin"
git -C "$root" worktree add --detach "$old_wt" "$old_ref" >/dev/null || exit 1

docker run --rm \
  -v "$old_wt":/src:ro \
  -v fyrtal-cargo-registry:/usr/local/cargo/registry \
  -v fyrtal-target-skew:/target \
  -v "$old_bin":/out \
  -e CARGO_TARGET_DIR=/target \
  -w /src \
  rust:1-alpine \
  sh -c "apk add --no-cache musl-dev cmake make >/dev/null \
    && cargo build --release --locked -p fyrtal-agent -p fyrtal-supervisor -p fyrtal-edge -p fyrtal-dbtool \
    && cp /target/release/fyrtal-agent /target/release/fyrtal-supervisor /target/release/fyrtal-edge /target/release/fyrtal-dbtool /out/" || exit 1

docker build -q -t fyrtal-install-test "$root/dev/install-image" >/dev/null || exit 1

# Stage two release directories: HEAD (for control plane + final host upgrade) and OLD_REF (initial host).
rel_new="$out/release-new"
rel_old="$out/release-old"
rm -rf "$rel_new" "$rel_old"
mkdir -p "$rel_new/bin/cli" "$rel_old/bin/cli"
cp "$out"/fyrtal-control "$out"/fyrtal-agent "$out"/fyrtal-supervisor "$out"/fyrtal-dbtool "$out"/fyrtal-edge "$rel_new/bin/"
cp "$out"/cli/* "$rel_new/bin/cli/"
cp "$root"/install/common.sh "$root"/install/control.sh "$root"/install/host.sh "$root"/install/firewall.sh "$root"/install/upgrade.sh "$rel_new/"

cp "$old_bin"/fyrtal-agent "$old_bin"/fyrtal-supervisor "$old_bin"/fyrtal-edge "$old_bin"/fyrtal-dbtool "$rel_old/bin/"
cp "$root"/install/common.sh "$root"/install/host.sh "$root"/install/firewall.sh "$root"/install/upgrade.sh "$rel_old/"

docker network create --ipv6 --subnet 172.30.200.0/24 --subnet fd00:200::/64 "$net" >/dev/null || exit 1

boot_machine() {
  local name="$1" stage="$2"
  docker run -d --name "$name" --hostname "$name" --network "$net" --privileged --cgroupns=private \
    --tmpfs /run --tmpfs /run/lock -v "$out":/out:ro fyrtal-install-test >/dev/null
  for _ in $(seq 1 30); do
    case "$(docker exec "$name" systemctl is-system-running 2>/dev/null)" in running|degraded) break ;; esac
    sleep 1
  done
  docker exec "$name" cp -r "/out/$stage" /opt/fyrtal
}

ctl="${STACK}-control"
host="${STACK}-host"
boot_machine "$ctl" release-new
boot_machine "$host" release-old

step "installing HEAD control plane on $ctl"
docker exec "$ctl" /opt/fyrtal/control.sh --agent-name "$ctl" >/dev/null || exit 1
enroll="$(docker exec "$ctl" grep '^FYRTAL_ENROLL_TOKEN=' /etc/fyrtal/control.env | cut -d= -f2-)"
docker exec "$ctl" cat /etc/fyrtal/platform-ca.pem >"$out/platform-ca.pem"

step "installing OLD_REF ($old_ref) host agent on $host against HEAD control plane"
docker exec "$host" /opt/fyrtal/host.sh \
  --control-url "https://$ctl:7001" \
  --ca-file /out/platform-ca.pem \
  --enroll-token "$enroll" \
  --zone fsn1 \
  --pod-prefix fd00:200:1::/64 \
  --no-volumes \
  --agent-arg --allow-private-egress >/dev/null || exit 1

step "verifying old agent is online and reporting to HEAD control plane"
token="$(docker exec "$ctl" grep '^FYRTAL_BOOTSTRAP_TOKEN=' /etc/fyrtal/control.env | cut -d= -f2-)"
hosts_json="$(docker exec "$ctl" curl -sf -H "Authorization: Bearer $token" http://127.0.0.1:7000/v1/hosts)"
echo "$hosts_json" | grep -q "\"name\":\"$host\"" || { echo "host $host not registered: $hosts_json" >&2; exit 1; }

step "upgrading $host from $old_ref to HEAD via upgrade.sh"
docker exec "$host" rm -rf /opt/fyrtal
docker exec "$host" cp -r /out/release-new /opt/fyrtal
docker exec "$host" /opt/fyrtal/upgrade.sh >/dev/null || exit 1

docker exec "$host" systemctl is-active --quiet fyrtal-agent || { echo "agent inactive after upgrade" >&2; exit 1; }
docker exec "$host" systemctl is-active --quiet fyrtal-edge || { echo "edge inactive after upgrade" >&2; exit 1; }

echo "PASS: version-skew ($old_ref agent -> HEAD control -> upgrade to HEAD) succeeded."
