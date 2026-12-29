#!/usr/bin/env bash
# Build from a local checkout or an adopter-supplied static Linux runner (arm64 or amd64).
# Usage: build.sh PROFILE [RUNNER] [ARCH] [--sources-file FILE] [--dockerfile FILE]
#                 [--policy-file FILE] [--archive-file FILE]
# An empty or omitted RUNNER builds one from this checkout. An omitted ARCH falls
# back to $ARCH, then to the Docker daemon's. --archive-file supplies a local
# vendor archive, still checked against its pinned digest, instead of a download.
# The other flags replace the manifest, the Dockerfile and the image-pinned
# profile policy. These inputs decide what is built, so they are never taken from
# the environment.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck source=scripts/common.sh
source "$root/scripts/common.sh"
if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 is required to build images." >&2
  exit 2
fi
for inherited in SOURCES_FILE DOCKERFILE POLICY_FILE ARCHIVE_FILE; do
  if [[ -n ${!inherited:-} ]]; then
    flag=$(LC_ALL=C tr 'A-Z_' 'a-z-' <<<"$inherited")
    echo "$inherited is set in the environment, which images/build.sh does not read. Unset it, and pass --$flag to use the file." >&2
    exit 2
  fi
done
positional=()
sources_arg=""
dockerfile_arg=""
policy_arg=""
archive_arg=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --sources-file|--dockerfile|--policy-file|--archive-file)
      if [[ -z ${2:-} ]]; then
        echo "$1 requires a file." >&2
        exit 2
      fi
      case "$1" in
        --sources-file) sources_arg=$2 ;;
        --dockerfile) dockerfile_arg=$2 ;;
        --policy-file) policy_arg=$2 ;;
        --archive-file) archive_arg=$2 ;;
      esac
      shift 2
      ;;
    --*) echo "Unknown flag: $1" >&2; exit 2 ;;
    *) positional+=("$1"); shift ;;
  esac
done
if [[ ${#positional[@]} -gt 3 ]]; then
  echo "Too many arguments: expected PROFILE [RUNNER] [ARCH]." >&2
  exit 2
fi
set -- ${positional[@]+"${positional[@]}"}
profile=${1:-}
if [[ -z "$profile" || ! "$profile" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ || "$profile" == *..* ]]; then
  echo "Set PROFILE to a valid profile ID (for example claude, codex, claude-code, codex-code, or a custom profile)." >&2
  exit 2
fi
arch=${3:-${ARCH:-$(detect_arch)}}
case "$arch" in
  arm64|amd64) ;;
  *) echo "Set ARCH to arm64 or amd64." >&2; exit 2 ;;
esac
case "$profile/$arch" in
  claude-code/amd64|codex-code/amd64)
    echo "Code mode supports linux/arm64 only: $profile cannot be built for $arch." >&2
    exit 2
    ;;
esac
oci_push_by_digest=${OCI_PUSH_BY_DIGEST:-0}
case "$oci_push_by_digest" in
  0|1) ;;
  *) echo "Invalid OCI_PUSH_BY_DIGEST '$oci_push_by_digest': expected 0 or 1." >&2; exit 2 ;;
esac
if [[ $oci_push_by_digest == 1 && -z ${OCI_PUSH_REF:-} ]]; then
  echo "OCI_PUSH_BY_DIGEST=1 requires OCI_PUSH_REF to be set to an untagged repository reference." >&2
  exit 2
fi
if [[ -n ${OCI_PUSH_REF:-} ]]; then
  if [[ $oci_push_by_digest == 1 ]]; then
    validate_oci_digest_push_ref "$OCI_PUSH_REF"
  else
    validate_oci_push_ref "$OCI_PUSH_REF"
  fi
fi
orig_pwd=$(pwd)
resolve_path() {
  case "$1" in
    /*) printf '%s\n' "$1" ;;
    *) printf '%s/%s\n' "$orig_pwd" "$1" ;;
  esac
}
oci_out=""
if [[ -n ${OCI_OUT:-} ]]; then
  oci_out=$(resolve_path "$OCI_OUT")
  mkdir -p "$(dirname "$oci_out")"
fi
oci_meta=""
if [[ -n ${OCI_METADATA_FILE:-} ]]; then
  oci_meta=$(resolve_path "$OCI_METADATA_FILE")
  mkdir -p "$(dirname "$oci_meta")"
fi
runner_src=""
if [[ -n ${2:-} ]]; then
  runner_src=$(resolve_path "$2")
fi
# Code-mode images reuse the vendor CLI archive of their base profile.
source_id=$profile
case "$profile" in
  claude-code) source_id=claude ;;
  codex-code) source_id=codex ;;
esac
sources_file=$(resolve_path "${sources_arg:-$root/images/sources.json}")
dockerfile=$(resolve_path "${dockerfile_arg:-$root/images/$profile.Dockerfile}")
policy_file=""
if [[ -n $policy_arg ]]; then
  policy_file=$(resolve_path "$policy_arg")
fi
archive_file=""
if [[ -n $archive_arg ]]; then
  archive_file=$(resolve_path "$archive_arg")
fi
if [[ ! -f "$sources_file" ]]; then
  echo "Sources manifest not found: $sources_file" >&2
  exit 2
fi
if [[ ! -f "$dockerfile" ]]; then
  echo "Dockerfile not found for profile $profile: $dockerfile" >&2
  exit 2
fi
if [[ -n "$policy_file" && ! -f "$policy_file" ]]; then
  echo "Policy file not found: $policy_file" >&2
  exit 2
fi
if [[ -n "$archive_file" && ! -f "$archive_file" ]]; then
  echo "Archive file not found: $archive_file" >&2
  exit 2
fi

build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT
if [[ -n $runner_src ]]; then
  cp "$runner_src" "$build/runner"
else
  # The runner contains the standard library of the Go version that builds it.
  want_go=$(sed -n 's/^toolchain //p' "$root/go.mod")
  have_go=$(GOTOOLCHAIN=local go env GOVERSION 2>/dev/null || true)
  if [[ $have_go == go* && $(printf '%s\n' "$want_go" "$have_go" | sort -V | head -n 1) != "$want_go" ]]; then
    echo "Warning: building the runner with $have_go. Install $want_go or later for its security fixes." >&2
  fi
  bash "$root/scripts/build-runner.sh" "$arch" "$build/runner" >/dev/null
fi

read_source_field() {
  local key=$1
  python3 - "$sources_file" "$source_id" "$arch" "$key" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
source_id, arch, key = sys.argv[2], sys.argv[3], sys.argv[4]
# "<id>@<arch>" pins an architecture-specific archive. A plain "<id>" entry is
# the arm64 archive, so amd64 builds need an explicit "<id>@amd64" entry.
entry = data.get(source_id + "@" + arch)
if entry is None and arch == "arm64":
    entry = data.get(source_id)
if entry is None:
    sys.stderr.write(f"Profile {source_id} has no {arch} source in {sys.argv[1]}.\n")
    sys.exit(2)
print(entry[key])
PY
}

url=$(read_source_field url)
digest=$(read_source_field sha512)
member=$(read_source_field member)
target=$(read_source_field target)

bash "$root/scripts/validate-source-pin.sh" \
  --url-label "archive URL in sources manifest" \
  --sha512-label "archive SHA-512 in sources manifest" \
  "$url" "$digest"

cd "$build"
epoch=${SOURCE_DATE_EPOCH:-$(git -C "$root" log -1 --format=%ct 2>/dev/null || echo 0)}
if [[ ! "$epoch" =~ ^[0-9]+$ ]]; then
  echo "Invalid SOURCE_DATE_EPOCH '$epoch': must be a non-negative integer Unix timestamp." >&2
  exit 2
fi
normalize_mtime() {
  local target=$1
  if date -u -d "@$epoch" +%Y%m%d%H%M.%S >/dev/null 2>&1; then
    TZ=UTC touch -t "$(date -u -d "@$epoch" +%Y%m%d%H%M.%S)" "$target"
  elif date -u -r "$epoch" +%Y%m%d%H%M.%S >/dev/null 2>&1; then
    TZ=UTC touch -t "$(date -u -r "$epoch" +%Y%m%d%H%M.%S)" "$target"
  fi
}
extract_cli() {
  local src_url=$1 expected_digest=$2 archive_member=$3 local_archive=${4:-}
  if [[ -n "$local_archive" ]]; then
    cp "$local_archive" archive.tgz
  else
    curl -fsSL --proto '=https' --proto-redir '=https' --retry 2 --max-time 300 "$src_url" -o archive.tgz
  fi
  if [[ $(openssl dgst -sha512 -binary archive.tgz | openssl base64 -A) != "$expected_digest" ]]; then
    echo "Archive checksum failed for $archive_member." >&2
    exit 1
  fi
  tar -xzf archive.tgz "$archive_member"
  rm archive.tgz
}

extract_cli "$url" "$digest" "$member" "$archive_file"
mv "$member" "$target"
chmod 0555 "$target"
normalize_mtime "$target"
if [[ -n "$policy_file" ]]; then
  bin_sha256=$(openssl dgst -sha256 "$target" | awk '{print $NF}')
  python3 - "$policy_file" "$profile" "$arch" "$bin_sha256" <<'PY'
import json, sys
p = json.load(open(sys.argv[1]))
profile, arch, got = sys.argv[2], sys.argv[3], sys.argv[4]
if p.get("id") != profile:
    sys.stderr.write(f"Policy id {p.get('id')!r} does not match profile {profile!r}.\n")
    sys.exit(1)
# Mirror Policy.BinarySHA256: sha256_by_arch wins; a plain sha256 pins arm64 only.
want = (p.get("sha256_by_arch") or {}).get(arch)
if want is None and arch == "arm64":
    want = p.get("sha256")
if want != got:
    sys.stderr.write(f"Policy {arch} binary digest {want!r} does not match extracted binary {got!r}.\n")
    sys.exit(1)
PY
  mkdir -p "$build/profiles"
  cp "$policy_file" "$build/profiles/$profile.json"
fi
chmod 0555 runner
normalize_mtime runner
# Code-mode images install their interpreter packages at build time and need
# the network; every other image builds with networking disabled.
network_args=(--network none)
if [[ $profile == *-code ]]; then
  network_args=()
fi
if [[ -n ${OCI_PUSH_REF:-} || -n $oci_out ]]; then
  buildx_args=(
    --platform "linux/$arch"
    ${network_args[@]+"${network_args[@]}"}
    --provenance=false
    --sbom=false
    --build-arg "SOURCE_DATE_EPOCH=$epoch"
    -f "$dockerfile"
  )
  if [[ -n ${OCI_PUSH_REF:-} ]]; then
    if [[ $oci_push_by_digest == 1 ]]; then
      buildx_args+=(--output "type=registry,name=$OCI_PUSH_REF,push-by-digest=true,name-canonical=true,rewrite-timestamp=true,oci-mediatypes=true")
    else
      buildx_args+=(--output "type=registry,name=$OCI_PUSH_REF,rewrite-timestamp=true,oci-mediatypes=true")
    fi
  fi
  if [[ -n $oci_out ]]; then
    buildx_args+=(--output "type=oci,dest=$oci_out,rewrite-timestamp=true")
  fi
  if [[ -n $oci_meta ]]; then
    buildx_args+=(--metadata-file "$oci_meta")
  fi
  if [[ ${NO_CACHE:-0} == 1 ]]; then
    buildx_args+=(--no-cache)
  fi
  BUILDX_NO_DEFAULT_ATTESTATIONS=1 SOURCE_DATE_EPOCH="$epoch" docker buildx build "${buildx_args[@]}" .
else
  docker_args=(
    --platform "linux/$arch"
    ${network_args[@]+"${network_args[@]}"}
    --build-arg "SOURCE_DATE_EPOCH=$epoch"
    --quiet
    -f "$dockerfile"
  )
  if [[ ${NO_CACHE:-0} == 1 ]]; then
    docker_args+=(--no-cache)
  fi
  BUILDX_NO_DEFAULT_ATTESTATIONS=1 SOURCE_DATE_EPOCH="$epoch" docker build "${docker_args[@]}" .
fi
