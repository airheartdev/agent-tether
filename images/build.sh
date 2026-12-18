#!/usr/bin/env bash
# Build from a local checkout or an adopter-supplied static Linux ARM64 runner.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
profile=$1
case "$profile" in
  claude|codex) ;;
  *) echo "Set PROFILE to claude or codex." >&2; exit 2 ;;
esac
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT
if [[ -n ${2:-} ]]; then
  cp "$2" "$build/runner"
else
  cd "$root"
  CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -buildvcs=false -o "$build/runner" ./cmd/agent-tether-runner
fi
cd "$build"
extract_cli() {
  local url=$1 digest=$2 member=$3
  curl -fsSL --retry 2 --max-time 300 "$url" -o archive.tgz
  if [[ $(openssl dgst -sha512 -binary archive.tgz | openssl base64 -A) != "$digest" ]]; then
    echo "Archive checksum failed for $member." >&2
    exit 1
  fi
  tar -xzf archive.tgz "$member"
  rm archive.tgz
}
if [[ $profile == claude ]]; then
extract_cli https://registry.npmjs.org/@anthropic-ai/claude-code-linux-arm64/-/claude-code-linux-arm64-2.1.346.tgz \
  'iQs5/P0ZcPgI3pkT8wN3m1eQFGrIO9YotOAGJic7Zsx5YNJzMxi2oBroNsj1SJgcY7f2nyQeDj5T/qaYw+lYcA==' package/claude
  mv package/claude claude
else
extract_cli https://registry.npmjs.org/@openai/codex/-/codex-0.154.0-linux-arm64.tgz \
  'KmTCB6ST484zeYlPpKP/K5P/gRaYmt6TihVD+zotoe6O9q0JSBP+FYvCz4A/zZXR7xDOHURTSjHp0sD8wWS0YQ==' package/vendor/aarch64-unknown-linux-musl/bin/codex
  mv package/vendor/aarch64-unknown-linux-musl/bin/codex codex
fi
docker build --platform linux/arm64 --network none --quiet -f "$root/images/$profile.Dockerfile" .
