#!/usr/bin/env bash
# Independently rebuild the AgentTether static Linux runner with a fresh Go build
# cache and check that it matches the primary build. Given OCI archives of images
# you built yourself, also rebuild those (claude and codex) with Docker Buildx
# --no-cache, verify each archive with standard skopeo tooling, and compare every
# digest. Releases publish the runner only.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck source=scripts/common.sh
source "$root/scripts/common.sh"

arch=""
epoch=""
runner=""
claude_oci=""
claude_meta=""
codex_oci=""
codex_meta=""

usage() {
  cat >&2 <<'EOF'
Usage: scripts/verify-reproducibility.sh --arch <arm64|amd64> --runner <path> \
  [--epoch <unix-seconds> \
   --claude-oci <path> --claude-meta <path> \
   --codex-oci <path> --codex-meta <path>]

Independently rebuilds the static Linux runner (with a fresh GOCACHE) and, when
the epoch and all four image files are given, both claude and codex OCI images (with NO_CACHE=1
and no registry push) using the independently rebuilt runner, then verifies:
  1. Runner binary SHA-256 matches the primary build byte-for-byte.
  2. Each primary and rebuilt OCI archive is verified with standard skopeo
     (`skopeo copy --all --preserve-digests` and `skopeo inspect` for
     linux/<arch>) and matches its buildx metadata containerimage.digest.
  3. Each rebuilt OCI image digest matches the primary build digest.
EOF
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --arch) [[ $# -ge 2 ]] || usage; arch=$2; shift 2 ;;
    --epoch) [[ $# -ge 2 ]] || usage; epoch=$2; shift 2 ;;
    --runner) [[ $# -ge 2 ]] || usage; runner=$2; shift 2 ;;
    --claude-oci) [[ $# -ge 2 ]] || usage; claude_oci=$2; shift 2 ;;
    --claude-meta) [[ $# -ge 2 ]] || usage; claude_meta=$2; shift 2 ;;
    --codex-oci) [[ $# -ge 2 ]] || usage; codex_oci=$2; shift 2 ;;
    --codex-meta) [[ $# -ge 2 ]] || usage; codex_meta=$2; shift 2 ;;
    -h|--help) usage ;;
    *) echo "Unknown flag: $1" >&2; usage ;;
  esac
done

case "$arch" in
  arm64|amd64) ;;
  *) echo "Invalid --arch '$arch': expected arm64 or amd64." >&2; exit 2 ;;
esac
# The image inputs are optional, but only all together.
inputs=("$runner")
with_images=0
if [[ -n "$epoch$claude_oci$claude_meta$codex_oci$codex_meta" ]]; then
  with_images=1
  if [[ ! "$epoch" =~ ^[0-9]+$ ]]; then
    echo "Invalid --epoch '$epoch': expected non-negative integer Unix timestamp." >&2
    exit 2
  fi
  inputs+=("$claude_oci" "$claude_meta" "$codex_oci" "$codex_meta")
fi
for required in "${inputs[@]}"; do
  if [[ -z "$required" || ! -f "$required" ]]; then
    echo "Missing required input file: '$required'." >&2
    exit 2
  fi
done

if [[ $with_images == 1 ]]; then
  command -v jq >/dev/null 2>&1 || { echo "jq is required." >&2; exit 2; }
  command -v skopeo >/dev/null 2>&1 || { echo "skopeo is required." >&2; exit 2; }
fi

orig_pwd=$(pwd)
resolve_path() {
  case "$1" in
    /*) printf '%s\n' "$1" ;;
    *) printf '%s/%s\n' "$orig_pwd" "$1" ;;
  esac
}

runner=$(resolve_path "$runner")
if [[ $with_images == 1 ]]; then
  claude_oci=$(resolve_path "$claude_oci")
  claude_meta=$(resolve_path "$claude_meta")
  codex_oci=$(resolve_path "$codex_oci")
  codex_meta=$(resolve_path "$codex_meta")
fi

read_meta_digest() {
  local meta_path=$1
  local digest
  digest=$(jq -r '.["containerimage.digest"] // empty' "$meta_path")
  if [[ ! "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
    echo "Missing or invalid containerimage.digest in '$meta_path': '$digest'" >&2
    return 1
  fi
  printf '%s\n' "$digest"
}

verify_oci_archive() {
  local tar_path=$1
  local oci_tmp out_dir digest_file digest inspect_json
  if [[ "$tar_path" == *:* ]]; then
    echo "OCI archive path '${tar_path}' must not contain ':'." >&2
    return 1
  fi
  oci_tmp=$(mktemp -d "${work}/oci-verify.XXXXXX")
  out_dir="${oci_tmp}/layout"
  digest_file="${oci_tmp}/digest.txt"

  skopeo --insecure-policy copy \
    --all \
    --preserve-digests \
    --digestfile "$digest_file" \
    "oci-archive:${tar_path}" \
    "oci:${out_dir}" >/dev/null || {
    rm -rf "$oci_tmp"
    return 1
  }

  digest=$(tr -d '[:space:]' < "$digest_file")
  if [[ ! "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
    echo "Invalid digest reported by skopeo for '${tar_path}': '${digest}'." >&2
    rm -rf "$oci_tmp"
    return 1
  fi

  inspect_json=$(skopeo --insecure-policy --override-os linux --override-arch "$arch" inspect "oci:${out_dir}") || {
    rm -rf "$oci_tmp"
    return 1
  }
  if ! jq -e --arg arch "$arch" '(.Os == "linux") and (.Architecture == $arch)' >/dev/null <<<"$inspect_json"; then
    echo "OCI archive '${tar_path}' config platform does not match linux/${arch}." >&2
    rm -rf "$oci_tmp"
    return 1
  fi

  rm -rf "$oci_tmp"
  printf '%s\n' "$digest"
}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/gocache" "$work/tmp" "$work/caller"

primary_runner_sha=$(sha256_file "$runner")
rebuilt_runner="$work/agent-tether-runner-linux-${arch}"
rebuilt_runner_stdout=$(
  cd "$work/caller"
  GOCACHE="$work/gocache" \
    TMPDIR="$work/tmp" \
    bash "$root/scripts/build-runner.sh" "$arch" "$rebuilt_runner"
)
rebuilt_runner_sha=$(sha256_file "$rebuilt_runner")
if [[ "$rebuilt_runner_stdout" != "$rebuilt_runner_sha" ]]; then
  echo "Runner build script output digest '$rebuilt_runner_stdout' does not match file SHA-256 '$rebuilt_runner_sha'." >&2
  exit 1
fi
if [[ "$primary_runner_sha" != "$rebuilt_runner_sha" ]]; then
  echo "Runner reproducibility mismatch for linux/${arch}: primary=${primary_runner_sha} rebuild=${rebuilt_runner_sha}" >&2
  exit 1
fi
echo "ok    reproducible runner/linux-${arch} sha256:${primary_runner_sha}"

verify_profile() {
  local profile=$1 primary_oci=$2 primary_meta=$3
  local primary_meta_digest primary_oci_digest rebuilt_oci rebuilt_meta rebuilt_meta_digest rebuilt_oci_digest

  primary_meta_digest=$(read_meta_digest "$primary_meta")
  primary_oci_digest=$(verify_oci_archive "$primary_oci")
  if [[ "$primary_meta_digest" != "$primary_oci_digest" ]]; then
    echo "Primary ${profile}/linux-${arch} metadata digest (${primary_meta_digest}) disagrees with skopeo OCI archive digest (${primary_oci_digest})." >&2
    exit 1
  fi

  rebuilt_oci="$work/${profile}-linux-${arch}.oci.tar"
  rebuilt_meta="$work/${profile}-linux-${arch}.metadata.json"
  (
    cd "$work/caller"
    env -u OCI_PUSH_REF -u OCI_PUSH_BY_DIGEST \
      ARCH="$arch" \
      NO_CACHE=1 \
      SOURCE_DATE_EPOCH="$epoch" \
      OCI_OUT="$rebuilt_oci" \
      OCI_METADATA_FILE="$rebuilt_meta" \
      TMPDIR="$work/tmp" \
      bash "$root/images/build.sh" "$profile" "$rebuilt_runner" "$arch"
  )

  rebuilt_meta_digest=$(read_meta_digest "$rebuilt_meta")
  rebuilt_oci_digest=$(verify_oci_archive "$rebuilt_oci")
  if [[ "$rebuilt_meta_digest" != "$rebuilt_oci_digest" ]]; then
    echo "Rebuilt ${profile}/linux-${arch} metadata digest (${rebuilt_meta_digest}) disagrees with skopeo OCI archive digest (${rebuilt_oci_digest})." >&2
    exit 1
  fi
  if [[ "$primary_meta_digest" != "$rebuilt_meta_digest" ]]; then
    echo "OCI image reproducibility mismatch for ${profile}/linux-${arch}: primary=${primary_meta_digest} rebuild=${rebuilt_meta_digest}" >&2
    exit 1
  fi
  echo "ok    reproducible ${profile}/linux-${arch} ${primary_meta_digest}"
}

if [[ $with_images == 1 ]]; then
  verify_profile claude "$claude_oci" "$claude_meta"
  verify_profile codex "$codex_oci" "$codex_meta"
fi
