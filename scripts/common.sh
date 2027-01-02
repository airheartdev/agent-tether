#!/usr/bin/env bash
# Shared helpers for AgentTether build and release scripts.

# Canonical SemVer 2.0.0 release tag ERE (vMAJOR.MINOR.PATCH[-prerelease][+build]).
# Compatible with both Bash ERE and Go RE2 (used by gh attestation verify).
# shellcheck disable=SC2034
SEMVER_TAG_ERE='v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?'

# OCI Distribution Spec tag grammar: [a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}.
OCI_TAG_ERE='^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$'

docker_arch_probe() {
  local seconds=${TETHER_DOCKER_PROBE_TIMEOUT:-5}
  if command -v timeout >/dev/null 2>&1; then
    timeout -k 1 "$seconds" docker version --format '{{.Server.Os}}/{{.Server.Arch}}' 2>/dev/null || return 1
    return 0
  fi
  local out_file
  out_file=$(mktemp "${TMPDIR:-/tmp}/tether-docker-arch.XXXXXX") || return 1
  docker version --format '{{.Server.Os}}/{{.Server.Arch}}' >"$out_file" 2>/dev/null &
  local pid=$!
  (
    spid=""
    trap 'if [[ -n $spid ]]; then kill "$spid" 2>/dev/null || true; fi; exit 0' TERM INT
    sleep "$seconds" &
    spid=$!
    wait "$spid" 2>/dev/null || exit 0
    kill -KILL "$pid" 2>/dev/null || true
  ) >/dev/null 2>&1 &
  local watcher=$!
  local status=0
  wait "$pid" 2>/dev/null || status=$?
  kill "$watcher" 2>/dev/null || true
  wait "$watcher" 2>/dev/null || true
  if [[ $status -eq 0 ]]; then
    cat "$out_file"
  fi
  rm -f "$out_file"
  return "$status"
}

# detect_arch resolves the default target architecture from GOARCH, then the
# native architecture of a Linux Docker daemon (on macOS, the
# Docker Desktop VM the runner runs in), then `go env GOARCH` and finally host
# `uname -m`.
detect_arch() {
  if [[ -n ${GOARCH:-} ]]; then
    printf '%s\n' "$GOARCH"
    return
  fi
  if command -v docker >/dev/null 2>&1; then
    local daemon_platform=""
    daemon_platform=$(docker_arch_probe || true)
    case "$daemon_platform" in
      linux/amd64) echo amd64; return ;;
      linux/arm64) echo arm64; return ;;
    esac
  fi
  if command -v go >/dev/null 2>&1; then
    go env GOARCH
    return
  fi
  case "$(uname -m)" in
    x86_64|amd64) echo amd64 ;;
    aarch64|arm64) echo arm64 ;;
    *) uname -m ;;
  esac
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    openssl dgst -sha256 -r "$1" | awk '{print $1}'
  fi
}

# validate_oci_push_ref rejects whitespace, commas (which break buildx --output CSV),
# digest-pinned push refs, trailing slashes, and invalid OCI tags in OCI_PUSH_REF.
validate_oci_push_ref() {
  local ref=${1:-}
  if [[ -z "$ref" ]]; then
    echo "Empty OCI_PUSH_REF." >&2
    return 2
  fi
  if [[ "$ref" =~ [[:space:],@] ]]; then
    echo "Invalid OCI_PUSH_REF '$ref': must not contain whitespace, commas, or '@'." >&2
    return 2
  fi
  local tail="${ref##*/}"
  if [[ -z "$tail" ]]; then
    echo "Invalid OCI_PUSH_REF '$ref': repository path must not end with '/'." >&2
    return 2
  fi
  if [[ "$tail" == *:* ]]; then
    local name_part="${tail%%:*}"
    local tag="${tail#*:}"
    if [[ -z "$name_part" || ! "$tag" =~ $OCI_TAG_ERE ]]; then
      echo "Invalid OCI tag '$tag' in OCI_PUSH_REF '$ref'." >&2
      return 2
    fi
  fi
}

# validate_oci_digest_push_ref validates an untagged repository reference for
# digest-only registry staging (OCI_PUSH_BY_DIGEST=1 / push-by-digest=true).
validate_oci_digest_push_ref() {
  local ref=${1:-}
  validate_oci_push_ref "$ref"
  local tail="${ref##*/}"
  if [[ "$tail" == *:* ]]; then
    echo "Invalid OCI_PUSH_REF '$ref' for OCI_PUSH_BY_DIGEST=1: must not include a tag." >&2
    return 2
  fi
}

# build_static GOOS GOARCH PACKAGE OUT builds a release binary of this checkout
# whose bytes depend only on the source and the Go version. OUT must be absolute.
# The calling script sets root.
# shellcheck disable=SC2154
build_static() {
  local goos=$1 goarch=$2 package=$3 out=$4
  (
    cd "$root"
    env -u GOCACHEPROG -u CC -u CXX -u CGO_CFLAGS -u CGO_CPPFLAGS -u CGO_CXXFLAGS -u CGO_FFLAGS -u CGO_LDFLAGS \
      CGO_ENABLED=0 \
      GOOS="$goos" \
      GOARCH="$goarch" \
      GOAMD64=v1 \
      GOARM64=v8.0 \
      GOFLAGS= \
      GOEXPERIMENT= \
      GOWORK=off \
      GOFIPS140=off \
      GOTOOLCHAIN=local \
      GOENV=off \
      go build -trimpath -buildvcs=false -mod=readonly -ldflags="-s -w -buildid=" -o "$out" "$package"
  )
}
