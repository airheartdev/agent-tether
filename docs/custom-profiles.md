# Custom profiles

A profile pins one version of an agent CLI and says how to check its requests. Claude Code and Codex are built in. Add your own here.

## Do you need Go?

| Your CLI | What you write |
|---|---|
| speaks Claude's or Codex's wire format | a policy file |
| has its own wire format | a policy file and a small Go program with a codec |

## Add a profile from a file

Put the files in one directory:

```text
/etc/acme/profiles/
  acme.json                 the policy
  fixtures/acme-1.0.0.json  the fixture, optional
```

Set the policy's `"codec"` to `"claude"` or `"codex"`. Then pass the directory, as an absolute path:

```sh
agent-tether -profiles /etc/acme/profiles -profile acme \
  -image sha256:<image> -endpoint <url> < input.json
```

For the service, pass `-profiles` to `agent-tether serve` and name the profile in each request.

Your profile runs like a built-in one, with the same image, gVisor and architecture rules. Also:

- It cannot reuse a built-in ID.
- If the directory fails to load, nothing starts.
- `-profiles` does not work with `insecure-dev`.
- Sessions accept built-in profiles only, for now.

## Put the policy in the image

The runner inside the image must hold the same policy file, in `/etc/agent-tether/profiles/<id>.json`, or it refuses to start. Build the image with it:

```sh
bash images/build.sh <id> --policy-file ... --sources-file ... --dockerfile ...
```

- Set `"launch"` to `"claude"`, `"codex"`, or `"generic"` for a custom codec.
- Pin the CLI binary for each architecture with `sha256_by_arch`. A plain `sha256` pins arm64 only.
- In `images/sources.json`, `<id>` is the arm64 archive and `<id>@amd64` is the amd64 one.

## Add a codec in Go

A flag cannot load Go code, so a new wire format needs your own small program:

1. Register the codec with `Registry.RegisterCodec`.
2. Load your directory with `Registry.RegisterDir`.
3. Get the profile with `Registry.Profile`.
4. Run it with `Host`.

[examples/custom-profile](../examples/custom-profile) is a complete, tested program that does this.

## Load profiles in Go

`NewRegistry` starts with the built-in `claude`, `codex`, `claude-code` and `codex-code` profiles. A zero `Registry` starts empty.

| To add | Use |
|---|---|
| a policy | `RegisterPolicy`, `RegisterFS` or `RegisterDir` |
| a fixture | `RegisterFixture`, `RegisterFixtureFS` or `RegisterFixtureDir` |
| a codec | `RegisterCodec` |

Every policy is checked when you add it. It must pin the CLI binary's SHA-256. An unknown profile ID fails with `ErrConfig`. `Result.Policy` holds the digest of the policy that ran, once the runner accepts startup.

A policy without a `codec` field uses its own ID as the codec name.

## Record a fixture

A fixture holds the exact requests one CLI version makes. Record it from your image:

```sh
agent-tether record --profile acme --image "$IMAGE" \
  --profiles-dir /etc/acme/profiles \
  --out /etc/acme/profiles/fixtures/acme-1.0.0.json
```

This runs the CLI in the sandbox against a scripted host, checks every turn with the real codec, and writes the `--out` file for you to review. It makes no network calls outside the sandbox. On a development host without gVisor, add `--runtime runc --allow-runc`.

To put several models or launch modes in one fixture, save each recording with `--save-session <path>`. On the next run, pass each saved file with `--verify-session <path>`, so the earlier recordings are checked again before the fixture is replaced. `--save-session` needs a file for `--out`, not `-`.

To move a built-in profile to a new CLI version, follow [CLI upgrades](cli-upgrade.md).
