# Images and releases

No release includes a container image. You build your own, and you can check that a released runner was built from its source.

## Build for amd64

`make image` and `scripts/build-runner.sh` derive the default target architecture from `GOARCH`, then the Docker daemon, then `go env GOARCH` / `uname -m`. Set `ARCH=amd64` or `ARCH=arm64` to override explicitly:

```sh
TETHER_IMAGE_claude=$(make image PROFILE=claude ARCH=amd64)
TETHER_IMAGE_codex=$(make image PROFILE=codex ARCH=amd64)
test -n "$TETHER_IMAGE_claude" && test -n "$TETHER_IMAGE_codex" && export TETHER_IMAGE_claude TETHER_IMAGE_codex
```

`images/build.sh` verifies the `linux/amd64` npm archives by SHA-512, and the runner verifies the extracted CLI binary against `sha256_by_arch.amd64` in the embedded profile policy. CI is set up to run the `runc` and `runsc` conformance matrices on `linux/arm64` and `linux/amd64`. Code mode is the exception: it supports `linux/arm64` only (see [Code mode](code-mode.md)).

## What a release contains

What a release publishes and the settings it needs are in the [release checklist](release.md).

A release is the Go module at its tag and, from `.github/workflows/release.yml`, a static runner binary for `linux/arm64` and `linux/amd64`. **It has no container images.** They would contain vendor CLIs that may not be redistributed ([vendor terms](vendor-terms.md)), so you build them yourself with `make image` and keep them in your own infrastructure.

A release also has the `agent-tether` command for macOS and Linux, on `arm64` and `amd64`, so a program that uses its [service](service-and-clients.md) does not need Go. `scripts/build-command.sh` builds the same file.

Build reproducible static Linux runners with `scripts/build-runner.sh <arm64|amd64>`. On semver release tags (`v*`), the release workflow builds each runner twice and compares the results, generates an SPDX 2.3 JSON SBOM with Syft, and creates GitHub SLSA provenance (`actions/attest-build-provenance`) and SBOM (`actions/attest-sbom`) attestations.

Each release artifact (`agent-tether-release-linux-<arch>`) holds the runner binary, its SPDX SBOM, its license texts and `SHA256SUMS-linux-<arch>.txt`. Verify a downloaded one from a checkout you trust (shown for `amd64`):

```sh
(cd release-amd64 && sha256sum -c SHA256SUMS-linux-amd64.txt)
bash scripts/verify-release.sh \
  --repo airheartdev/agent-tether \
  --release-tag v0.1.0-rc.5 \
  --binary release-amd64/agent-tether-runner-linux-amd64

# Equivalent standard command:
gh attestation verify release-amd64/agent-tether-runner-linux-amd64 \
  --repo airheartdev/agent-tether \
  --cert-identity "https://github.com/airheartdev/agent-tether/.github/workflows/release.yml@refs/tags/v0.1.0-rc.5" \
  --cert-oidc-issuer "https://token.actions.githubusercontent.com"
```

Pass `--predicate-type https://spdx.dev/Document/v2.3` to `gh attestation verify` to verify the attached SPDX SBOM attestation directly.

To check that the runner was built from the tag, check out the tag and rebuild it with a fresh `GOCACHE` and the Go version that `GO_VERSION` in `release.yml` names:

```sh
bash scripts/verify-reproducibility.sh --arch amd64 --runner release-amd64/agent-tether-runner-linux-amd64
```

## Reproduce your own images

Your own images are reproducible too. Build them as OCI archives, and the same script rebuilds both with `NO_CACHE=1` and compares the digests. It needs Docker Buildx, `jq` and `skopeo` (`skopeo copy --all --preserve-digests` and `skopeo inspect` check each archive):

```sh
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
export SOURCE_DATE_EPOCH
bash scripts/build-runner.sh amd64 out/runner
for profile in claude codex; do
  OCI_OUT=out/$profile.oci.tar OCI_METADATA_FILE=out/$profile.metadata.json \
    bash images/build.sh $profile out/runner amd64
done
bash scripts/verify-reproducibility.sh --arch amd64 --epoch "$SOURCE_DATE_EPOCH" --runner out/runner \
  --claude-oci out/claude.oci.tar --claude-meta out/claude.metadata.json \
  --codex-oci out/codex.oci.tar --codex-meta out/codex.metadata.json
```

`TETHER_TEST_OCI_REPRO=1 go test -race -run TestOCIImageBuildReproducible .` does the same for both architectures. To compare two archives of one image with standard commands only:

```sh
for build in out/claude rebuilt/claude; do
  skopeo --insecure-policy copy --all --preserve-digests --digestfile $build.digest \
    oci-archive:$build.oci.tar oci:$build-layout
  skopeo --insecure-policy --override-os linux --override-arch amd64 inspect oci:$build-layout \
    | jq -e '.Os == "linux" and .Architecture == "amd64"'
done
diff -u out/claude.digest rebuilt/claude.digest
jq -r '.["containerimage.digest"]' out/claude.metadata.json rebuilt/claude.metadata.json
```
