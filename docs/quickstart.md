# Quickstart

Run Claude Code in a sandbox and watch its model and tool calls come to your code. You need no API key: a small script stands in for the model.

## Before you start

You need:

- a Linux host with Docker (arm64 or amd64), or a Mac with Docker Desktop
- Go 1.26.12 or later, Bash, curl, OpenSSL, Python 3 and tar
- on Linux, [gVisor](production-gvisor.md#host-prerequisites), which AgentTether uses by default

Native Windows isn't supported for now.

## Build the image

Get the source at the release tag:

```sh
git clone --branch v0.1.0-rc.4 \
  https://github.com/airheartdev/agent-tether
cd agent-tether
```

Build the image and install the command:

```sh
TETHER_IMAGE_claude=$(make image PROFILE=claude)
go install ./cmd/agent-tether
export PATH="$PATH:$(go env GOPATH)/bin"
```

The build downloads a vendor archive and validates its SHA-512 checksum before extracting a single binary. The runner checks its SHA-256 digest before execution. The runtime images contain no Node installation. You must follow each CLI's [terms](vendor-terms.md).

`make image` prints an image ID, and the first line keeps it for the next step. To use Codex as well, build it with `TETHER_IMAGE_codex=$(make image PROFILE=codex)`.

## Start the stand-in model

Open a second terminal in the same folder and leave this running:

```sh
python3 examples/first-attempt/model.py
```

It asks for one lookup, then answers from the result. It contacts no provider.

## Run one attempt

Back in the first terminal:

```sh
agent-tether -profile claude -image "$TETHER_IMAGE_claude" \
  -endpoint http://127.0.0.1:18080/model -tool "$PWD/examples/first-attempt/lookup" <<'JSON'
{"instructions":"Summarize the lookup.","parts":["Example"],"model":"claude-sonnet-4-6","max_tokens":8192,"max_turns":3,"tools":[{"name":"lookup","description":"Look up a topic.","schema":{"type":"object","properties":{"topic":{"type":"string"}},"required":["topic"]}}]}
JSON
```

On a Mac, use this instead. Docker Desktop on macOS or Windows does not have gVisor. This is weaker isolation, for development only.

```sh
agent-tether -profile claude -image "$TETHER_IMAGE_claude" -runtime runc -allow-runc \
  -endpoint http://127.0.0.1:18080/model -tool "$PWD/examples/first-attempt/lookup" <<'JSON'
{"instructions":"Summarize the lookup.","parts":["Example"],"model":"claude-sonnet-4-6","max_tokens":8192,"max_turns":3,"tools":[{"name":"lookup","description":"Look up a topic.","schema":{"type":"object","properties":{"topic":{"type":"string"}},"required":["topic"]}}]}
JSON
```

The command prints one JSON result. Its `Text` is `Summary: Example facts about Example.`

## What happened

1. Claude Code started in the sandbox and made a model call. AgentTether sent it to the endpoint.
2. The stand-in model asked for the `lookup` tool. AgentTether ran your `lookup` program on the host, outside the sandbox.
3. Claude Code got the result and made a second model call. The stand-in model answered it.

## If it fails

- **The error names `runsc` or the runtime:** gVisor isn't set up. Follow the [host setup](production-gvisor.md#host-prerequisites), or use the Mac command for development.
- **The image is refused:** `$TETHER_IMAGE_claude` is empty in this terminal. Build again, or set it in the terminal you run the command from.
- **The model can't be reached:** check that `model.py` is still running in the other terminal.

## Next

- Put your own provider behind the endpoint: [Models and tools](models-and-tools.md)
- Call it from Python or TypeScript: [Service and clients](service-and-clients.md)
- See what the sandbox does and doesn't stop: [How it works](how-it-works.md)

Do not use production credentials or enable live traffic with this release.
