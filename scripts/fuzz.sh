#!/usr/bin/env bash
# Run bounded native Go fuzzing for every Fuzz* target in every buildable package.
set -euo pipefail

FUZZ_TIME="${FUZZ_TIME:-10s}"
LIST_ONLY=0
if [[ "${1:-}" == "--list" ]]; then
  LIST_ONLY=1
  shift
fi

PKGS=()
if [[ "$#" -gt 0 ]]; then
  PKGS=("$@")
else
  pkg_out="$(go list ./...)"
  while IFS= read -r pkg; do
    [[ -n "$pkg" ]] && PKGS+=("$pkg")
  done <<< "$pkg_out"
fi

if [[ "${#PKGS[@]}" -eq 0 ]]; then
  echo "no Go packages discovered" >&2
  exit 1
fi

total=0
discovered_pkgs=()
for pkg in "${PKGS[@]}"; do
  list_out="$(go test -list '^Fuzz' "$pkg")"
  targets=()
  while IFS= read -r line; do
    if [[ "$line" == Fuzz* ]]; then
      targets+=("$line")
    fi
  done <<< "$list_out"

  if [[ "${#targets[@]}" -eq 0 ]]; then
    continue
  fi
  discovered_pkgs+=("$pkg")

  for target in "${targets[@]}"; do
    total=$((total + 1))
    if [[ "$LIST_ONLY" -eq 1 ]]; then
      printf '%s %s\n' "$pkg" "$target"
      continue
    fi
    echo "==> fuzzing ${pkg} ${target} (fuzztime=${FUZZ_TIME})"
    go test -run '^$' -fuzz "^${target}$" -fuzztime "${FUZZ_TIME}" "$pkg"
  done
done

if [[ "$total" -eq 0 ]]; then
  echo "no fuzz targets discovered across ${PKGS[*]}" >&2
  exit 1
fi

if [[ "$(go env GOOS)" == "linux" && "$#" -eq 0 ]]; then
  for required in "github.com/airheartdev/agent-tether" "github.com/airheartdev/agent-tether/cmd/agent-tether-runner"; do
    found=0
    for dp in ${discovered_pkgs[@]+"${discovered_pkgs[@]}"}; do
      if [[ "$dp" == "$required" ]]; then
        found=1
        break
      fi
    done
    if [[ "$found" -ne 1 ]]; then
      echo "expected fuzz targets in ${required} on Linux, found none" >&2
      exit 1
    fi
  done
fi

if [[ "$LIST_ONLY" -eq 0 ]]; then
  echo "Completed bounded native fuzzing for ${total} targets (fuzztime=${FUZZ_TIME})."
fi
