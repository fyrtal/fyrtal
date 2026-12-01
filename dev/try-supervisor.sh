#!/usr/bin/env bash
# Runs one real pod with the supervisor alone, without a control plane or agent.
#
# Everything happens in throwaway Docker containers, so nothing is installed on
# the machine: a privileged container with podman plays the role of a host.
#
# Usage: dev/try-supervisor.sh
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
out="$root/dev/.out"

"$root/dev/build-linux.sh"
cp "$root/dev/pod-example.json" "$out/pod.json"
cp "$root/dev/host-scenario.sh" "$out/host-scenario.sh"

echo "==> running the pod on a throwaway host"
docker run --rm --privileged \
  --sysctl net.ipv6.conf.all.disable_ipv6=0 \
  --sysctl net.ipv6.conf.default.disable_ipv6=0 \
  --sysctl net.ipv6.conf.all.forwarding=1 \
  -v "$out":/out:ro \
  quay.io/podman/stable \
  bash /out/host-scenario.sh
