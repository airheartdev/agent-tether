#!/usr/bin/env bash
# Install the desktop vendor CLIs that images/sources.json pins into DIR, and
# print the TETHER_DEV_* settings the real-CLI dev-mode tests read.
# Usage: install-desktop-clis.sh PLATFORM DIR   (PLATFORM: darwin-arm64)
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
platform=${1:-}
cli_dir=${2:-}
if [[ -z $platform || -z $cli_dir ]]; then
  echo "Usage: install-desktop-clis.sh PLATFORM DIR" >&2
  exit 2
fi
command -v jq >/dev/null 2>&1 || { echo "jq is required." >&2; exit 2; }
mkdir -p "$cli_dir"
cli_dir=$(cd "$cli_dir" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

pin() {
  local value
  value=$(jq -r --arg key "$1@$platform" --arg field "$2" '.[$key][$field] // empty' "$root/images/sources.json")
  if [[ -z $value ]]; then
    echo "images/sources.json has no $2 for $1@$platform." >&2
    return 1
  fi
  printf '%s\n' "$value"
}

install_cli() {
  local profile=$1 url sha512 member sha256 target got
  url=$(pin "$profile" url)
  sha512=$(pin "$profile" sha512)
  member=$(pin "$profile" member)
  sha256=$(pin "$profile" sha256)
  target=$(pin "$profile" target)
  curl -fsSL --proto '=https' --proto-redir '=https' --retry 2 --max-time 300 "$url" -o "$work/$profile.tgz"
  got=$(openssl dgst -sha512 -binary "$work/$profile.tgz" | openssl base64 -A)
  if [[ $got != "$sha512" ]]; then
    echo "Archive SHA-512 mismatch for $profile@$platform: got $got want $sha512" >&2
    return 1
  fi
  mkdir "$work/$profile"
  tar -xzf "$work/$profile.tgz" -C "$work/$profile" "$member"
  got=$(openssl dgst -sha256 -r "$work/$profile/$member" | awk '{print $1}')
  if [[ $got != "$sha256" ]]; then
    echo "Binary SHA-256 mismatch for $profile@$platform: got $got want $sha256" >&2
    return 1
  fi
  mv "$work/$profile/$member" "$cli_dir/$target"
  chmod 0755 "$cli_dir/$target"
  local path="$cli_dir/$target" name
  name=$(tr '[:lower:]' '[:upper:]' <<<"$profile")
  settings+="TETHER_DEV_$name=$path"$'\n'"TETHER_DEV_${name}_SHA256=$sha256"$'\n'
}

settings=""
install_cli claude
install_cli codex
# Printed only once both are installed, so a failure sets nothing.
printf '%s' "$settings"
