#!/usr/bin/env bash
# Verify AgentTether release binaries using standard GitHub attestations
# (`gh attestation verify`). Releases publish no container images.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck source=scripts/common.sh
source "$root/scripts/common.sh"

repo="airheartdev/agent-tether"
workflow=".github/workflows/release.yml"
oidc_issuer="https://token.actions.githubusercontent.com"
release_tag=""
binaries=()

usage() {
  cat >&2 <<'EOF'
Usage: scripts/verify-release.sh [--repo owner/repo] [--release-tag vX.Y.Z] \
  --binary path/to/runner [--binary path/to/runner]...

Verifies the SLSA build provenance and SPDX SBOM of each --binary via
`gh attestation verify`.
EOF
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo)
      [[ $# -ge 2 ]] || usage
      repo=$2
      shift 2
      ;;
    --release-tag)
      [[ $# -ge 2 ]] || usage
      release_tag=$2
      shift 2
      ;;
    --binary)
      [[ $# -ge 2 ]] || usage
      binaries+=("$2")
      shift 2
      ;;
    -h|--help)
      usage
      ;;
    *)
      echo "Unknown flag: $1" >&2
      usage
      ;;
  esac
done

if [[ ${#binaries[@]} -eq 0 ]]; then
  echo "At least one --binary is required." >&2
  usage
fi

if [[ ! "$repo" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]]; then
  echo "Invalid --repo '$repo': expected owner/repo." >&2
  exit 2
fi

escape_ere() {
  # shellcheck disable=SC2016
  printf '%s' "$1" | sed 's/[.[\*^$()+?{|\\]/\\&/g'
}

builder_uri="https://github.com/${repo}/${workflow}"
gh_id_args=()

if [[ -n "$release_tag" ]]; then
  release_tag_ere="^${SEMVER_TAG_ERE}$"
  if [[ ! "$release_tag" =~ $release_tag_ere ]]; then
    echo "Invalid --release-tag '$release_tag': expected semver tag vMAJOR.MINOR.PATCH[-prerelease][+build]." >&2
    exit 2
  fi
  cert_identity="${builder_uri}@refs/tags/${release_tag}"
  gh_id_args+=(--cert-identity "$cert_identity")
else
  cert_identity_regexp="^$(escape_ere "$builder_uri")@refs/tags/${SEMVER_TAG_ERE}$"
  gh_id_args+=(--cert-identity-regex "$cert_identity_regexp")
fi

command -v gh >/dev/null 2>&1 || { echo "gh CLI is required." >&2; exit 2; }

for bin in "${binaries[@]}"; do
  gh attestation verify "$bin" \
    --repo "$repo" \
    --cert-oidc-issuer "$oidc_issuer" \
    "${gh_id_args[@]}" \
    --predicate-type "https://slsa.dev/provenance/v1"
  gh attestation verify "$bin" \
    --repo "$repo" \
    --cert-oidc-issuer "$oidc_issuer" \
    "${gh_id_args[@]}" \
    --predicate-type "https://spdx.dev/Document/v2.3"
  echo "ok    verified provenance and SBOM attestations for $bin"
done
