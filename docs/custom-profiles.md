# Custom profiles

A profile pins one version of an agent CLI and says how to check its requests. Claude Code and Codex are built in. Add your own here.

## Profile registry

Use `NewRegistry` to start from the embedded `claude`, `codex`, `claude-code` and `codex-code` profiles and extend it with `RegisterFS`, `RegisterDir` or `RegisterPolicy`, or start from a zero-value `Registry` for an empty set. Every registered profile is strictly decoded, checked for a pinned binary SHA-256 digest and given an architecture-bound policy digest for the `start` frame, and `Result.Policy` (including the JSON output of `agent-tether`) retains the verified policy digest once the runner accepts startup. Unknown profile IDs continue to fail with `ErrConfig`.

To run a host-registered third-party profile through the standard runner, bake its policy file into `/etc/agent-tether/profiles/<id>.json` inside the image (for example with `bash images/build.sh <id> --policy-file ... --sources-file ... --dockerfile ...`) and set `"launch"` to `"claude"`, `"codex"`, or `"generic"` when using a custom codec. Pin the binary for each target architecture with `sha256_by_arch` (a plain `sha256` pins arm64 only). In `images/sources.json`, a plain `<id>` entry is the arm64 archive and `<id>@amd64` is the amd64 archive.

## Add a profile without a fork

`agent-tether` and `agent-tether serve` take `-profiles <dir>`, an absolute directory of host-supplied profiles that are loaded next to the built-in ones: every `<dir>/<id>.json` is a profile policy (`Registry.RegisterDir`) and, when `<dir>/fixtures` exists, every `<dir>/fixtures/<id>-<version>.json` is a versioned fixture (`Registry.RegisterFixtureDir`). Select one with `-profile <id>` for an attempt, or with the request's `profile` on `serve`.

```sh
agent-tether -profiles /etc/acme/profiles -profile acme -image sha256:<image> -endpoint <url> < input.json
agent-tether serve -socket /run/agent-tether.sock -profiles /etc/acme/profiles
```

A host-supplied profile is resolved and run exactly like a built-in one. It needs an immutable `sha256:` image, it defaults to gVisor (`runsc`) and needs the same `runc` opt-out, its policy digest is bound to the target architecture (the Docker daemon's, as for built-in profiles), and the runner inside the image must hold the same policy file under `/etc/agent-tether/profiles/` or it refuses to start. A profile cannot reuse a built-in ID, a directory that fails to load fails the command before anything starts, and `-profiles` cannot be combined with the `insecure-dev` runtime. Session mode in the runner still accepts built-in profiles only.

This covers any CLI that speaks a wire format the module already has a codec for: set the policy's `"codec"` to `"claude"` or `"codex"`. A CLI with a new wire format needs a Go codec, and a flag cannot load Go code, so the adopter builds its own small main: register the codec with `Registry.RegisterCodec`, load the same directory with `Registry.RegisterDir`, resolve the profile with `Registry.Profile` and run it through `Host`. [`examples/custom-profile`](../examples/custom-profile) is a complete, tested main that does this for a minimal prompt-and-answer wire format, with its policy file in `examples/custom-profile/profiles/`.

## Codecs and fixtures

Each `Policy` names its codec through the optional `codec` field (defaulting to the profile `id`). Built-in CLI fingerprints live in versioned JSON fixtures under `profiles/fixtures/<profile>-<version>.json` instead of Go constants. Hosts can register additional codecs with `Registry.RegisterCodec` (or `CodecRegistry.Register`), load versioned fixtures with `RegisterFixture`, `RegisterFixtureFS` or `RegisterFixtureDir`, and assemble a `Profile` with `Registry.Profile`.

## Record fixtures for a CLI upgrade

Run `agent-tether record --profile <id> --image "$IMAGE"` to exercise a pinned CLI image against a scripted in-process host inside the networkless gVisor (`runsc`) sandbox (pass `--runtime runc --allow-runc` to opt out on development hosts), extract deterministic request fingerprints, self-verify every captured turn against the real codec, and write a reviewable fixture JSON file (`profiles/fixtures/<profile>-<version>.json`). Recording makes no network calls outside the sandbox.

When merging multiple models or launch modes into one fixture, pass `--save-session <path>` to retain a recording's captured session and repeatable `--verify-session <path>` flags on subsequent merges so `agent-tether record` reverifies prior capture sessions alongside the new captures before replacing the fixture. `--save-session` requires a file `--out` destination and cannot be combined with `--out -` so a failed session commit can never leave partial fixture output on stdout.

## Upgrade a pinned CLI

See [docs/cli-upgrade.md](cli-upgrade.md) for the end-to-end upgrade workflow. `images/sources.json` holds the pinned archive URLs and SHA-512 checksums read by `images/build.sh`. Run `scripts/upgrade-cli.sh` locally or trigger `.github/workflows/cli-upgrade.yml` to update digests, rebuild and check the image, record the new fixture, run conformance and open a reviewable pull request. Both `cmd/upgrade-cli` and `agent-tether record` assume one developer or one CI job runs in its own git checkout (concurrent local edits to the same files are out of scope), write files directly in place, and rely on `git restore`/`git clean` of owned paths for rollback on failure.
