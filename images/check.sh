#!/usr/bin/env bash
# Inspect both final environment settings and recorded layer commands without logging their values.
set -euo pipefail
if [[ $# -eq 0 ]]; then
  echo 'Provide at least one image ID.' >&2
  exit 2
fi
for image in "$@"; do
  if [[ -z $image ]]; then
    echo 'Image ID must not be empty.' >&2
    exit 2
  fi
  config=$(docker image inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$image")
  history=$(docker image history --no-trunc --format '{{.CreatedBy}}' "$image")
  if grep -Ei '(^|[[:space:]])[[:alnum:]_]*(API_KEY|AUTH_TOKEN|SECRET|CREDENTIAL|PASSWORD|PRIVATE_KEY|ACCESS_KEY_ID|(HTTP|HTTPS|FTP|ALL)_PROXY)=' <<<"$config
$history" >/dev/null; then
    echo 'A credential variable was found in the runtime image.' >&2
    exit 1
  fi
done
