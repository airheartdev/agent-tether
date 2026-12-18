# AgentTether

AgentTether is a Go module for running an isolated agent loop while the host authorizes model and tool calls. The module is public and in prerelease. Build from a reviewed prerelease tag.

The host owns credentials, application policy and side effects. The sandbox receives synthetic credentials for a local listener. Adopters build their own images from vendor distributions and must comply with each CLI's terms.

See the [security policy](SECURITY.md) before reporting a vulnerability.

## Local builds

Build on a Linux ARM64 Docker host with Go 1.26, Bash, curl, OpenSSL and tar. The build downloads a vendor archive and validates its SHA-512 checksum before extracting a single binary. The runner checks its SHA-256 digest before execution. The runtime images contain no Node installation.

```sh
export TETHER_IMAGE_claude=$(make image PROFILE=claude)
export TETHER_IMAGE_codex=$(make image PROFILE=codex)
TETHER_RUNTIME=runc TETHER_TEST_IMAGE="$TETHER_IMAGE_claude" go test -race -count=1 ./...
TETHER_RUNTIME=runsc go test -count=1 -run TestProfileTurns
```

Use `RUNNER=/absolute/path/to/static/binary` to supply a runner built from an adopter's Go module graph. The gVisor test requires the Docker runtime named runsc configured with OCI seccomp enforcement. The tested release is release-20261214.0. The runc profile requires a private read-only cgroup v2 hierarchy and Landlock.

See the [protocol](PROTOCOL.md) for the trust boundary and message types. These profiles have only been exercised with synthetic callbacks. Do not use production credentials or enable live traffic.

## Run one attempt

Install the command with `go install ./cmd/agent-tether` from a verified checkout. The command reads a single JSON input, POSTs the host's conversation to a trusted model endpoint and writes the result to stdout. Keep authentication at the endpoint. Use HTTPS or a numeric loopback HTTP address. A redirect ends the attempt.

```sh
agent-tether -profile claude -image "$TETHER_IMAGE_claude" -runtime runc \
  -endpoint http://127.0.0.1:8080/model -tool /opt/example/lookup <<'JSON'
{"instructions":"Summarize the lookup.","parts":["Example"],"model":"claude-sonnet-4-6","max_tokens":8192,"max_turns":3,"tools":[{"name":"lookup","description":"Look up a topic.","schema":{"type":"object","properties":{"topic":{"type":"string"}},"required":["topic"]}}]}
JSON
```

The endpoint receives `Input` and `History`. Return an answer such as `{"Text":"Example summary."}` or `{"Call":{"id":"call_1","name":"lookup","arguments":{"topic":"Example"}}}`. A tool executable receives that call on stdin and returns a JSON object such as `{"Text":"Example facts.","Stop":false}`. The executable runs on the host with the operator's permissions. It must authorize the requested tool, validate arguments and enforce spending limits before doing work. Never construct a shell command from model output.

For a Go integration, construct a profile with `Builtin`, supply your `Authority`, `Model` and `Tool` to `Host`, and call `Run` with a deadline. The [container test](container_test.go) demonstrates the complete exchange. The [domain test](domain_test.go) demonstrates a custom codec and starter on an in-memory transport. These test doubles do not provide isolation.

## Verification

Run `make test` and the container checks above. For the state machine, supply `JAVA` and `TLA_JAR` pointing to Java and TLC 1.7.4, then run `bash model/run.sh`. The script verifies the jar digest before execution. CI builds images locally on disposable runners and does not publish them.

## Qualifying a profile

The [container tests](container_test.go) use the reusable `conformance.Profile` suite. Pass a registered profile, its model label and an inspection function. Use `conformance.Docker` for Docker or supply an equivalent external inspector for a custom starter. The inspector must check the running instance before any prompt is sent. The suite then runs a synthetic provider, verifies the tool exchange and returns the canonical turns for parity comparisons. Run the watchdog and negative codec tests alongside this suite.
