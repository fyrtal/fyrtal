#!/usr/bin/env bash
# Builds static Linux binaries of every Fyrtal program into dev/.out.
#
# The build runs in a throwaway Rust container. Cargo's registry and the build
# directory live in Docker volumes, so later builds are incremental.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
out="$root/dev/.out"
mkdir -p "$out"

echo "==> building Fyrtal for Linux"
docker run --rm \
  -v "$root":/src:ro \
  -v fyrtal-cargo-registry:/usr/local/cargo/registry \
  -v fyrtal-target:/target \
  -v "$out":/out \
  -e CARGO_TARGET_DIR=/target \
  -w /src \
  rust:1-alpine \
  sh -c 'apk add --no-cache musl-dev cmake make >/dev/null \
    && cargo build --release --locked --workspace \
    && cp /target/release/fyrtal-supervisor /target/release/fyrtal-dbtool /target/release/fyrtal-agent /target/release/fyrtal-control /target/release/fyrtal-cloud /target/release/fyrtal-edge /out/ \
    && mkdir -p /out/cli \
    && case "$(uname -m)" in x86_64) arch=amd64 ;; *) arch=arm64 ;; esac \
    && cp /target/release/fyrtal "/out/cli/fyrtal-linux-$arch"'
