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
(
  cd "$root"
  env -u GOCACHEPROG -u CC -u CXX -u CGO_CFLAGS -u CGO_CPPFLAGS -u CGO_CXXFLAGS -u CGO_FFLAGS -u CGO_LDFLAGS \
    CGO_ENABLED=0 \
    GOOS=linux \
    GOARCH="$arch" \
    GOAMD64=v1 \
    GOARM64=v8.0 \
    GOFLAGS= \
    GOEXPERIMENT= \
    GOWORK=off \
    GOFIPS140=off \
    GOTOOLCHAIN=local \
    GOENV=off \
    go build -trimpath -buildvcs=false -mod=readonly -ldflags="-s -w -buildid=" -o "$out" ./cmd/agent-tether-runner
)
sha256_file "$out"
