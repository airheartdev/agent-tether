#!/usr/bin/env bash
# Build a reproducible agent-tether command for the host and print its SHA-256.
# Usage: build-command.sh <darwin|linux> <arm64|amd64> [OUT]
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck source=scripts/common.sh
source "$root/scripts/common.sh"
platform="${1:-}-${2:-}"
case "$platform" in
  darwin-arm64|darwin-amd64|linux-arm64|linux-amd64) ;;
  *) echo "Usage: build-command.sh <darwin|linux> <arm64|amd64> [OUT]" >&2; exit 2 ;;
esac
out=${3:-"$root/dist/agent-tether-$platform"}
case "$out" in
  /*) ;;
  *) out="$PWD/$out" ;;
esac
mkdir -p "$(dirname "$out")"
build_static "$1" "$2" ./cmd/agent-tether "$out"
sha256_file "$out"
