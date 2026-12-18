# Changelog

## v0.1.0-rc.3

First public release. The code matches v0.1.0-rc.2; only this changelog, the README and a `.gitignore` changed.

## v0.1.0-rc.2

The Codex verifier accounts for omitted numeric bounds in local MCP declarations. The host retains the complete schema. The CI job installs the pinned gVisor archive.

## v0.1.0-rc.1

The initial candidate includes a Go host, command-line host, isolated Linux ARM64 runner and local image builds.

Security-sensitive pins include Claude Code 2.1.346 and Codex 0.154.0. The profile files record the executable digests. Review changes to vendor pins, checksums, generated wrappers, confinement and launch policy before upgrading.
