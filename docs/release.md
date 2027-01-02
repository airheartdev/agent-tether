# Release checklist

What a release is, what has to be set up before the first one, and how a consumer checks it. The release workflow is `.github/workflows/release.yml`. It first ran for a tag at `v0.1.0-rc.4`; `v0.1.0-rc.3` was tagged before the workflow existed.

## What pushing a `v*` tag publishes

A tag that is not valid SemVer (`vMAJOR.MINOR.PATCH`, with an optional prerelease and build part) fails the workflow. A valid one publishes:

| What | Where | Who can get it |
|---|---|---|
| The Go module | The tag itself | Everyone |
| The static runner binary for `linux/arm64` and `linux/amd64`, its SPDX SBOM, its license texts and `SHA256SUMS-linux-<arch>.txt` | Workflow artifact `agent-tether-release-linux-<arch>`, kept for 90 days | Any signed-in GitHub user |
| The `agent-tether` command for `darwin` and `linux`, each `arm64` and `amd64`, with its SBOM, license texts and checksums | Workflow artifact `agent-tether-release-command-<os>-<arch>`, kept for 90 days | Any signed-in GitHub user |
| SLSA provenance and an SBOM attestation for each runner and each command | GitHub attestations and the public Sigstore log | Everyone. The log entry is permanent and names the repository and the tag |

The Go module proxy keeps a fetched version for good, so a tag must never be moved or reused.

**No container image is published.** The images contain vendor CLIs that may not be redistributed ([vendor-terms.md](vendor-terms.md)), so users build them. The workflow also does not create a GitHub Release, or an npm or PyPI package of the clients. After 90 days the binaries are gone unless somebody attaches them to a GitHub Release.

## Repository settings

- **Actions** enabled, with the `ubuntu-24.04`, `ubuntu-24.04-arm` and `macos-15` runners available. If only selected actions are allowed, include `actions/*`.
- **Workflow permissions.** Every workflow declares what it needs, so the default token can and should be read-only. `release.yml` needs `id-token: write` and `attestations: write`, which an organization policy can block.
- **"Allow GitHub Actions to create and approve pull requests"** is needed only by `cli-upgrade.yml`.
- **Protection.** Add a ruleset that limits who can create `v*` tags and forbids moving or deleting them, because pushing one publishes. Protect `main` and require the `verify.yml` jobs.
- **Private vulnerability reporting** enabled, because SECURITY.md points to it.

No signing key or repository secret is needed.

## Before the tag

1. In `CHANGELOG.md`, name the version, say what has not been tested, and check the list of breaking changes. Make the versions in `clients/python/pyproject.toml` and `clients/typescript/package.json` agree with it.
2. Check the pinned Go toolchain: `GO_VERSION` in `release.yml` and the `toolchain` line in `go.mod` (the `go` line is the oldest version a consumer may use). The runner binary contains the standard library of that exact version, so take the newest patch release.
3. Run `make test` (with `python3` and Node 22.18 or later, after `npm --prefix clients/typescript ci`), then the container suite as in [Testing](testing.md) under both `runc` and `runsc`.
4. Get a green `verify.yml` run on the exact commit to be tagged. It starts real boxes under the pinned gVisor on both architectures, and `release.yml` refuses a commit without one.
5. Start `release.yml` by hand on that commit. Without a tag it builds, rebuilds and compares, and writes the SBOMs, but it does not attest or upload.
6. Create and push the tag.

The published `main` shares no commit with the development history. A release is one new commit on top of the published `main` that holds the whole release tree; the development history is not published.

## After the tag

1. Every job has to be green. The command is built on macOS and on Linux, and a difference of one byte fails its job. The jobs of one matrix publish independently, so one platform can be out while another failed.
2. Verify the release as a consumer, from another machine (below).
3. Attach the runners, the commands, and their SBOMs, license texts and checksums to a GitHub Release, so that they outlive the 90 days. Programs that install the command download it from there.
4. Publish the docs site, [agenttether.dev](https://agenttether.dev), from `main`. Its install commands name a release, so `site.yml` fails on `main` while that tag does not exist. Once it is green, run `npm ci --ignore-scripts && npm run build && npx wrangler@4.177.0 deploy` in `website/`, signed in to the Cloudflare account that holds the domain. Check that the home page shows the new version. `website/www` redirects `www.agenttether.dev` there and needs a deploy only when it changes.

A bad release is not repaired by moving its tag. Add a `retract` line to `go.mod` and publish a new version.

## Verifying a release (consumer)

Needs `gh` (signed in). Use the scripts of a checkout you trust.

```sh
TAG=v0.1.0-rc.5; ARCH=amd64
gh run list --repo airheartdev/agent-tether --workflow release.yml --branch "$TAG"
gh run download <run-id> --repo airheartdev/agent-tether \
  --name "agent-tether-release-linux-$ARCH" --dir "release-$ARCH"
(cd "release-$ARCH" && sha256sum -c "SHA256SUMS-linux-$ARCH.txt")

# Provenance and SBOM attestations.
bash scripts/verify-release.sh --repo airheartdev/agent-tether --release-tag "$TAG" \
  --binary "release-$ARCH/agent-tether-runner-linux-$ARCH"
```

Always pass `--release-tag`: it requires a certificate issued to `release.yml` at exactly that tag, and without it any release tag is accepted. The checksums alone prove nothing about the origin, because they come from the same place as the files. The equivalent plain `gh attestation verify` command, and how to rebuild the runner and compare it, are in the [images and releases guide](images-and-releases.md#what-a-release-contains).

## Supported platforms

| Platform | Support |
|---|---|
| Linux host, arm64 or amd64, with gVisor (`runsc`, `--oci-seccomp`) | The production configuration |
| Linux host with `runc` | Development only, by explicit opt-out |
| macOS with Docker Desktop (`runc`), or `insecure-dev` | Development only |
| Native Windows | Unsupported and not checked in CI. The Docker starter refuses it |
| The box (runner and images) | `linux/arm64` and `linux/amd64`; code mode needs `runc` and is `linux/arm64` only (`ErrCodeModeArch` otherwise) |

No release is supported for production use yet ([SECURITY.md](../SECURITY.md)). The profiles have been exercised only with synthetic callbacks.
