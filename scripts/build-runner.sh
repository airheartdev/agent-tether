#!/usr/bin/env bash
# Build a reproducible static Linux agent-tether-runner binary and print its SHA-256.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck source=scripts/common.sh
source "$root/scripts/common.sh"
arch=${1:-${ARCH:-$(detect_arch)}}
orig_pwd=$(pwd)
out=${2:-"$root/dist/agent-tether-runner-linux-$arch"}
case "$out" in
  /*) ;;
  *) out="$orig_pwd/$out" ;;
esac
case "$arch" in
  arm64|amd64) ;;
  *) echo "Unsupported arch: $arch (expected arm64 or amd64)." >&2; exit 2 ;;
esac
mkdir -p "$(dirname "$out")"
build_static linux "$arch" ./cmd/agent-tether-runner "$out"
sha256_file "$out"
