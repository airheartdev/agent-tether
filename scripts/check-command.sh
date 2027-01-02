#!/usr/bin/env bash
# Start the service of a built agent-tether command and wait for its health answer.
# Usage: check-command.sh BINARY
set -euo pipefail
[[ $# -eq 1 && -x $1 ]] || { echo "Usage: check-command.sh BINARY" >&2; exit 2; }
work=$(mktemp -d /tmp/tether.XXXXXX) # a socket's path must be short
"$1" serve -socket "$work/s" </dev/null &
pid=$!
trap 'kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; rm -rf "$work"' EXIT
for _ in $(seq 50); do
  if curl -fsS --max-time 2 --unix-socket "$work/s" http://localhost/v1/health 2>/dev/null; then
    echo "ok    $1 serves"
    exit 0
  fi
  kill -0 "$pid" 2>/dev/null || break
  sleep 0.2
done
echo "$1 did not answer on its socket." >&2
exit 1
