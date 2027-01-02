# Testing

How to test AgentTether itself, and how to qualify your own profile.

## Check the images and run the tests

Get the source as in the [quickstart](quickstart.md), then build both images:

```sh
TETHER_IMAGE_claude=$(make image PROFILE=claude)
TETHER_IMAGE_codex=$(make image PROFILE=codex)
test -n "$TETHER_IMAGE_claude" && test -n "$TETHER_IMAGE_codex" && export TETHER_IMAGE_claude TETHER_IMAGE_codex
```

In the same shell, check them and run the tests:

```sh
(
  set -eu
  test -n "$TETHER_IMAGE_claude" && test -n "$TETHER_IMAGE_codex"
  export TETHER_TEST_IMAGE="$TETHER_IMAGE_claude"
  bash images/check.sh "$TETHER_IMAGE_claude" "$TETHER_IMAGE_codex"
  TETHER_RUNTIME=runc go test -race -count=1 ./...
)
```

On a Linux host with gVisor, also run `TETHER_RUNTIME=runsc go test -count=1 -run TestProfileTurns .` (Docker Desktop has no gVisor, so this fails there).

Use `RUNNER=/absolute/path/to/static/binary` to supply a runner built from an adopter's Go module graph. The gVisor test requires the Docker runtime named runsc configured with OCI seccomp enforcement. The pinned release is release-20261214.0. The runc profile requires a private read-only cgroup v2 hierarchy and Landlock.

## Full verification

Run `make test` and the container checks above. For the state machines (both attempt mode and session mode), supply `JAVA` and `TLA_JAR` pointing to Java and TLC 1.7.4, then run `bash model/run.sh` (also run by the `model` job in `.github/workflows/verify.yml`). The script verifies the jar digest before execution.

The session model checks the same phases the host keeps in `sessionPhase`, the single outbox authorization slot and the opening lease renewal. CI builds images locally on disposable runners and does not publish them.

## Qualify a profile

The [container tests](../container_test.go) use the reusable `conformance.Profile` suite. Pass a registered profile, its model label and an inspection function. Use `conformance.Docker` for Docker or supply an equivalent external inspector for a custom starter. The inspector must check the running instance before any prompt is sent. The suite then runs a synthetic provider, verifies the tool exchange and returns the canonical turns for parity comparisons. Run the watchdog and negative codec tests alongside this suite.

## Test sessions in containers

`TestSessionProfileE2E` in [container_test.go](../container_test.go) exercises `conformance.SessionProfile` for both pinned CLIs (`claude` and `codex`) under `TETHER_RUNTIME=runc` (Docker) and `TETHER_RUNTIME=runsc` (gVisor), covering external isolation inspection, multi-turn non-native sessions with host MCP tool dispatch and `SendMessage`, and opt-in `NativeFeatures` local tool permissions and confinement. Run:

```sh
(
  set -eu
  test -n "$TETHER_IMAGE_claude" && test -n "$TETHER_IMAGE_codex"
  export TETHER_IMAGE_claude TETHER_IMAGE_codex
  bash images/check.sh "$TETHER_IMAGE_claude" "$TETHER_IMAGE_codex"
  TETHER_RUNTIME=runc go test -race -count=1 -run 'TestProfileTurns|TestSessionProfileE2E' .
  TETHER_RUNTIME=runsc go test -race -count=1 -run 'TestProfileTurns|TestSessionProfileE2E' .
)
```

## Fuzzing

Run bounded native Go fuzzing across every buildable fuzz target (host, dev-mode HTTP/MCP, and Linux in-box runner targets on Linux) with `FUZZ_TIME=10s bash scripts/fuzz.sh`. The targets include the strict JSON, frame, tool-authorization, runtime-report and dev-mode HTTP/MCP parsers and both wire codecs, covering the verifiers (`FuzzWireCodecClaude`, `FuzzWireCodecCodex`) and the response encoders (`FuzzWireCodecClaudeEncode`, `FuzzWireCodecCodexEncode`).

CI runs `bash scripts/fuzz.sh` in the `fuzz` job of `.github/workflows/verify.yml` on `ubuntu-24.04` (`10s` per target on push and pull request, `60s` per target on the nightly schedule).

## Docs site

`website/` builds the docs site from the Markdown in this repository. A new page in `docs/` needs a line in `website/src/lib/docs/manifest.ts`. The build fails on an unlisted page or a link that points to nothing.

```sh
cd website
npm ci --ignore-scripts
npm run dev
```

To check a change, run `npm run check`, `npm test`, `npm run build`, then `npm run test:browser`. The browser tests need `npx playwright install chromium webkit` once.
