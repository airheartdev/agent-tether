#!/usr/bin/env bash
# Inspect both final environment settings and recorded layer commands without logging their values.
set -euo pipefail
for image in "$@"; do
  config=$(docker image inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$image")
  history=$(docker image history --no-trunc --format '{{.CreatedBy}}' "$image")
  if grep -Ei '(^|[[:space:]])[[:alnum:]_]*(API_KEY|AUTH_TOKEN|SECRET|CREDENTIAL|PASSWORD|PRIVATE_KEY|ACCESS_KEY_ID)=' <<<"$config
$history" >/dev/null; then
    echo 'A credential variable was found in the runtime image.' >&2
    exit 1
  fi
done
