# Vendor CLI terms guidance

> **Disclaimer:** This document is operational engineering guidance describing how AgentTether invokes third-party vendor CLIs. It is **not legal advice**. Vendor terms of service, acceptable use policies and software licenses change over time; adopters must review the current terms for each vendor and consult their own legal counsel before production deployment.

## 1. How AgentTether runs vendor CLIs

Understanding the exact execution architecture is essential when reviewing vendor terms:

1. **No binary redistribution by AgentTether.** AgentTether ships Go source code, profile manifests (`profiles/claude.json`, `profiles/codex.json`) and local build scripts (`images/build.sh`). It does **not** bundle vendor binaries or publish prebuilt container images. Each adopter downloads vendor archives directly from the official distribution registry, verifies the pinned SHA-512 archive digest, and builds private runtime images locally.
2. **Unmodified binary execution.** The runner checks the SHA-256 digest of the extracted vendor binary before `execve` (`cmd/agent-tether-runner/cli_linux.go`). The vendor executable is never patched, decompiled or reverse-engineered.
3. **Host-owned API credentials (`G1`).** In this release the container's network is off (`--network=none`), and it receives only a synthetic placeholder credential (`placeholder` / `Bearer placeholder`) for a local loopback HTTP listener. The host process makes every real provider request using the adopter's own commercial API credentials, enforcing the adopter's billing, rate limits, data retention settings and provider terms.
4. **Telemetry, updates and network tools disabled.** Profiles disable auto-updaters, telemetry, nonessential traffic, auto-memory/compaction (in attempt mode) and built-in network tools via documented vendor CLI flags and environment variables.

## 2. Per-vendor guidance

### 2.1 Anthropic Claude Code CLI (`profiles/claude.json`)

- **Pinned package:** `@anthropic-ai/claude-code` (`2.1.346`, `profiles/claude.json`).
- **Commercial API credentials vs. consumer subscriptions:**
  - **Allowed billing path:** Authenticate on the host with **Anthropic Commercial API keys** (or authorized cloud marketplaces such as AWS Bedrock or Google Cloud Vertex AI) under Anthropic's Commercial Terms of Service. Programmatic, automated and multi-user backend execution is intended for API-billed accounts.
  - **Not allowed:** Do **not** use consumer subscription credentials (such as personal Claude Pro or Max OAuth/session tokens) to drive automated, server-side or multi-tenant workloads behind AgentTether. Consumer subscription terms generally restrict credentials to interactive personal use by the individual subscriber.
- **Redistribution:** `@anthropic-ai/claude-code` is proprietary software distributed under Anthropic's commercial terms. Do not publish or redistribute container images containing `/opt/claude` to public registries or third parties; build and store images strictly inside your own private infrastructure.
- **Modification & reverse engineering:** Keep the official binary unmodified (enforced automatically by the profile's SHA-256 check). Do not use AgentTether to bypass usage policies, safety filters or rate limits.
- **Session mode (`S4`) considerations:** Enabling native CLI features or subagents in opt-in session mode still sends all model traffic through the host's commercial API account; confirm your commercial agreement covers automated multi-turn/subagent orchestration and check any beta-header terms (`beta=true`).

### 2.2 OpenAI Codex CLI (`profiles/codex.json`)

- **Pinned package:** `@openai/codex` (`0.154.0`, `profiles/codex.json`).
- **CLI license vs. API service terms:**
  - The Codex CLI binary (`@openai/codex`) is distributed as open-source software under the **Apache-2.0** license. If you ever distribute derived images or packages internally or externally, comply with Apache-2.0 notice and license attribution obligations (`LICENSE` / `NOTICE`).
  - **Model API traffic** sent from the host is governed separately by OpenAI's Business Terms / API Service Terms (or your cloud provider's terms if routing to Azure OpenAI or another authorized endpoint).
- **Commercial API credentials vs. consumer subscriptions:**
  - **Allowed billing path:** Authenticate host model calls with **OpenAI API keys** under OpenAI API/Business terms (or an authorized enterprise endpoint). Routing Codex to a local loopback provider uses Codex's documented `model_provider="local"` configuration flag.
  - **Not allowed:** Do **not** proxy consumer ChatGPT Plus/Pro subscription logins to serve automated or multi-user backend traffic.
- **Redistribution:** Even though Codex CLI is Apache-2.0 licensed, AgentTether's recommended workflow remains building private images locally from pinned official archives and preserving license/notice files.

### 2.3 Custom and third-party profiles (`A1`, `A2`)

When registering a third-party vendor CLI through an open profile registry (`A1`) or custom codec (`A2`):

- Audit the vendor's CLI software license (proprietary vs. OSS) and binary redistribution restrictions before building or storing images.
- Verify that redirecting the CLI's base URL to a local host proxy and billing traffic through commercial API credentials is permitted by the vendor's terms.
- Confirm whether the vendor requires specific user-agent headers, billing headers or attribution, and keep the binary unmodified with a pinned SHA-256 digest.

## 3. Adopter compliance checklist

Before enabling any profile in staging or production:

1. **Use commercial API billing on the host.** Never supply consumer subscription tokens to host callbacks.
2. **Keep runtime images private.** Do not push images containing proprietary vendor binaries to public container registries.
3. **Preserve binary integrity.** Rely on `images/build.sh` SHA-512 archive checks and the runner's pre-exec SHA-256 check; never patch vendor binaries.
4. **Enforce usage policies on the host.** Because AgentTether passes provider requests through host callbacks, enforce content moderation, safety screening, data-residency routing, zero-data-retention headers and acceptable-use controls in the host provider client.
5. **Re-verify on upgrades.** Whenever bumping a pinned CLI version (`profiles/*.json`) or enabling opt-in session-mode features (`S4`), re-check the vendor's release license and updated terms of service.
