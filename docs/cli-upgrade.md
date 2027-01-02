# CLI upgrade pipeline

This document describes the repeatable path from a new vendor CLI release to a verified and released AgentTether profile.

## Overview

Each built-in profile separates four artifacts:

1. **Archive pin (`images/sources.json`)** — the vendor archive URL, base64 SHA-512 checksum and extracted binary path consumed by `images/build.sh`. The `<profile>@darwin-arm64` entry, which also holds the binary's SHA-256, is the CLI the desktop CI job runs (`scripts/install-desktop-clis.sh`). They live here and not in the workflow because the token of a GitHub Actions run may not change workflow files.
2. **Profile policy (`profiles/<profile>.json`)** — the pinned CLI `version`, binary `sha256` verified by the runner before exec, CLI arguments, environment and tool prefix.
3. **Code-mode policy (`profiles/<profile>-code.json`)** — the same version and binary for the code-mode image, which is built from the same archive.
4. **Versioned fixture (`profiles/fixtures/<profile>-<version>.json`)** — the request fingerprints, headers, reminders and prompt hashes enforced by the host codec.

No Go source file holds vendor hashes or CLI version numbers.

## Steps

### Automated path (local or CI)

Run `scripts/upgrade-cli.sh` (a thin wrapper around `go run ./cmd/upgrade-cli`) from a **clean git working tree** on a Linux Docker host (arm64 or amd64) with the build tools, `python3` and Node 22.18 or later, after `npm --prefix clients/typescript ci`, or dispatch the `.github/workflows/cli-upgrade.yml` workflow:

```sh
bash scripts/upgrade-cli.sh \
  --profile claude \
  --version 2.1.347 \
  --archive-sha512 "<base64-sha512 of the arm64 archive>" \
  --archive-sha512-amd64 "<base64-sha512 of the amd64 archive>" \
  --desktop-sha512 "darwin-arm64=<base64-sha512 of the macOS archive>" \
  --runtime runc
```

The Go pipeline in `cmd/upgrade-cli` assumes one developer or one CI job runs in its own git checkout; other local processes editing the same files concurrently are out of scope. It executes in order:

1. **Pre-flight checks:** verifies it is running at the top-level of a git working tree with a valid `HEAD`, confirms every owned path in its fixed list (`images/sources.json`, `profiles/claude.json`, `profiles/claude-code.json`, `profiles/codex.json`, `profiles/codex-code.json`, and `profiles/fixtures`) is clean in git and not gitignored, confirms no owned path or its parent (including the target fixture path) is a symlink, validates that `--archive-url` is an `https://` URL with no embedded user info, query string or fragment, and validates that `--archive-sha512` is a canonical 64-byte base64 SHA-512 digest.

   A `--desktop-sha512 PLATFORM=DIGEST` is required for each desktop platform `images/sources.json` pins for the profile.
2. **Archive verification and in-place pin update:** downloads the vendor Linux (arm64 and amd64) and desktop archives over HTTPS (refusing protocol downgrades or credentialed redirects) or reads `--archive-file`, `--archive-file-amd64` and `--desktop-file PLATFORM=PATH` (at most 512 MiB each), verifies each archive SHA-512 before inspecting tar contents, hashes each regular binary member's SHA-256, and writes the updated `profiles/<profile>.json` (both `sha256_by_arch` entries), `profiles/<profile>-code.json` (the architectures it already pins) and `images/sources.json` (every entry of the profile) directly in place, so all of them move to the new version together.
3. **Image rebuild (`images/build.sh`, `images/check.sh`):** compiles the static runner embedding the updated policy, builds the networkless container image from the verified local archive of the Docker host's architecture (`--archive-file`), and runs `images/check.sh`, which checks only the image `.Config.Env` and `docker image history` for selected credential variable names; it does not scan image contents.
4. **Offline fixture recording (`agent-tether record`):** runs the newly built image inside the networkless sandbox against a scripted in-process host (making zero network calls outside the sandbox), self-verifies every captured turn against the real codec, and writes deterministic request fingerprints directly to `profiles/fixtures/<profile>-<version>.json`.
5. **Verification (`make test` and conformance):** runs `make test` (the Go suite, the Python and TypeScript client checks, and `go vet` for Linux arm64 and amd64), and both `TestProfileTurns/<profile>` and `TestProfileThinking/<profile>` against the rebuilt image under the chosen runtime (`runc` or `runsc`).
6. **Review and version bump:** inspect the resulting pull request diff:
   - confirm the archive URL, SHA-512 digest and binary SHA-256 match the vendor release;
   - inspect every change in `profiles/fixtures/<profile>-<version>.json` (billing header pattern, SDK identity, reminder text, permissions/skills/environment hashes);
   - record the upgraded pin in `CHANGELOG.md` and tag the next release once approved ([release checklist](release.md));
   - the pull request is opened with the workflow's own token, and GitHub starts no workflow for such a push. Close and reopen it to run `verify.yml` on it.

### Rollback on failure

Git handles undo with no staging directories, quarantine files, locks, or recovery journals. On any failure after pre-flight checks, `cmd/upgrade-cli` restores exactly its fixed owned paths (`images/sources.json`, `profiles/claude.json`, `profiles/claude-code.json`, `profiles/codex.json`, `profiles/codex-code.json`, and `profiles/fixtures`) using `git restore --source=HEAD --staged --worktree -- <owned paths>` followed by `git clean -fd -- <owned paths>`. It never deletes anything outside those owned paths.

An interrupted run (Ctrl-C, or `SIGTERM` to the `upgrade-cli` process itself and not to `go run`) ends the command it is running, with that command's children, and is rolled back too.

### Recording additional models without a CLI upgrade

To add a new model's reminder or prompt hashes to an existing CLI version without changing Go code, run:

```sh
go run ./cmd/agent-tether record \
  --profile claude \
  --image "$TETHER_IMAGE_claude" \
  --runtime runc --allow-runc \
  --model claude-opus-4-6 \
  --out profiles/fixtures/claude-2.1.346.json
```

`agent-tether record` merges the new `models.<model>` entry into the existing fixture file while preserving previously recorded models.

For profiles whose policy pins a fixed model flag (such as built-in `codex`), pass `--model-neutral` to `scripts/upgrade-cli.sh` (or set `model_neutral: true` in `.github/workflows/cli-upgrade.yml`) alongside `--model <model>` to opt into neutral launch across both fixture recording and the `TestProfileTurns` / `TestProfileThinking` conformance runs (`TETHER_MODEL_NEUTRAL` / `TETHER_MODEL_NEUTRAL_<profile>`).

When an alternate `--model` or `--model-neutral` is specified during a CLI upgrade, `cmd/upgrade-cli` always records and qualifies the profile's default model/mode first (resolved directly from `DefaultRecordModel`) and then merges and qualifies the alternate model/mode.

During multi-target upgrades, `cmd/upgrade-cli` retains each target's captured session (`--save-session`) in its temporary work directory outside the repository and passes the default session to `--verify-session` when merging the alternate target so both capture sets are reverified against the merged fixture.
