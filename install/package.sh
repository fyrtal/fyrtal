#!/usr/bin/env bash
# Builds a release: one archive with the programs and the install scripts, to be
# copied to a server and unpacked there.
#
# Usage: install/package.sh [amd64|arm64]     default: this machine's architecture
#
# The programs are static, so the archive runs on any Linux of that architecture.
# Building for the other architecture runs under emulation and is slow the first time.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
case "$(uname -m)" in x86_64|amd64) native=amd64 ;; *) native=arm64 ;; esac
arch="${1:-$native}"
case "$arch" in amd64|arm64) ;; *) echo "usage: $0 [amd64|arm64]" >&2; exit 1 ;; esac
version="$(grep -m1 '^version' "$root/Cargo.toml" | cut -d'"' -f2)"
name="fyrtal-$version-linux-$arch"
work="$root/install/.out"
stage="$work/$name"
rm -rf "$stage"
mkdir -p "$stage/bin/cli"

echo "==> building Fyrtal $version for linux/$arch"
docker run --rm --platform "linux/$arch" \
  -v "$root":/src:ro \
  -v fyrtal-cargo-registry:/usr/local/cargo/registry \
  -v "fyrtal-target-$arch":/target \
  -v "$stage/bin":/out \
  -e CARGO_TARGET_DIR=/target \
  -w /src \
  rust:1-alpine \
  sh -c "apk add --no-cache musl-dev cmake make >/dev/null \
    && cargo build --release --locked --workspace \
    && cd /target/release \
    && cp fyrtal-control fyrtal-cloud fyrtal-agent fyrtal-supervisor fyrtal-dbtool fyrtal-edge fyrtal-wasm /out/ \
    && cp fyrtal /out/cli/fyrtal-linux-$arch"

cp "$root"/install/common.sh "$root"/install/control.sh "$root"/install/host.sh "$root"/install/edge.sh "$root"/install/edge-ha.sh "$root"/install/firewall.sh "$root"/install/upgrade.sh "$stage/"
cp "$root/INSTALL.md" "$stage/"
chmod 0755 "$stage"/*.sh
tar -C "$work" -czf "$work/$name.tar.gz" "$name"
echo
echo "$work/$name.tar.gz"
