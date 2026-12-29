#!/usr/bin/env bash
# Scripted CLI upgrade pipeline (A5). Delegates all pipeline logic to cmd/upgrade-cli.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
exec go -C "$root" run ./cmd/upgrade-cli "$@"
