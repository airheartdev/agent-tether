import assert from "node:assert/strict";
import { spawn, execFileSync } from "node:child_process";
import type { ChildProcess } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { AgentTetherClient, CallbackError, TetherError } from "../src/index.ts";
import type { Call, Definition, IdleEvent } from "../src/index.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, "../../..");
const DIGEST = `sha256:${"a".repeat(64)}`;
const LOOKUP_TOOL: Definition = {
  name: "lookup",
  description: "Look up a value.",
  schema: {
    type: "object",
    properties: { query: { type: "string" } },
    required: ["query"],
  },
};

function createDeferred<T = void>() {
  let resolve!: (v: T | PromiseLike<T>) => void;
  let reject!: (err: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

describe("TypeScript C1 client conformance", () => {
  let tmpdir = "";
  let sock = "";
  let proc: ChildProcess | null = null;
  let client: AgentTetherClient;

  before(async () => {
    tmpdir = fs.mkdtempSync("/tmp/at-ts-");
    sock = path.join(tmpdir, "s.sock");

    let harnessBin = process.env.TETHER_C1_HARNESS;
    if (!harnessBin) {
      harnessBin = path.join(tmpdir, "c1harness");
      execFileSync("go", ["build", "-o", harnessBin, "./internal/c1harness"], {
        cwd: ROOT_DIR,
        stdio: "pipe",
      });
    }

    proc = spawn(harnessBin, ["-socket", sock], { stdio: ["ignore", "pipe", "pipe"] });
    const ready = createDeferred<void>();
    let outBuf = "";
    let errBuf = "";
    proc.stdout?.setEncoding("utf8");
    proc.stderr?.setEncoding("utf8");
    proc.stdout?.on("data", (chunk: string) => {
      outBuf += chunk;
      if (outBuf.includes("READY")) ready.resolve();
    });
    proc.stderr?.on("data", (chunk: string) => {
      errBuf += chunk;
    });
    proc.on("exit", (code) => {
      if (!outBuf.includes("READY")) {
        ready.reject(new Error(`c1harness exited early (code=${code}, stderr=${errBuf})`));
      }
    });
    await ready.promise;
    client = new AgentTetherClient(sock);
  });

  after(async () => {
    if (proc && proc.exitCode === null) {
      proc.kill("SIGTERM");
      await new Promise<void>((res) => {
        const t = setTimeout(() => {
          proc?.kill("SIGKILL");
          res();
        }, 3000);
        proc?.once("exit", () => {
          clearTimeout(t);
          res();
        });
      });
    }
    if (tmpdir) fs.rmSync(tmpdir, { recursive: true, force: true });
  });

  it("checks health", async () => {
    const h = await client.health();
    assert.equal(h.status, "ok");
    assert.equal(h.protocol, 1);
  });

  it("runs an attempt with tool exchange and C5 cache usage totals", async () => {
    const toolCalls: Call[] = [];
    const res = await client.runAttempt({
      profile: "claude",
      image: DIGEST,
      heartbeatMs: 100,
      leaseMs: 3000,
      graceMs: 300,
      input: {
        instructions: "Do research.",
        parts: ["Research"],
        model: "claude-sonnet-4-6",
        max_tokens: 4096,
        max_turns: 3,
        tools: [LOOKUP_TOOL],
      },
      model: (conv) => {
        const hist = (conv.History as unknown[] | null) ?? [];
        if (hist.length === 0) {
          return {
            call: { id: "call_ts_1", name: "lookup", arguments: { query: "alpha" } },
            usage: {
              input_tokens: 100,
              output_tokens: 20,
              cache_read_tokens: 60,
              cache_write_tokens: 40,
              model: "claude-sonnet-4-6",
            },
          };
        }
        return {
          text: "done-from-ts",
          usage: {
            input_tokens: 150,
            output_tokens: 30,
            cache_read_tokens: 90,
            model: "claude-sonnet-4-6",
          },
        };
      },
      tool: (call) => {
        toolCalls.push(call);
        return { text: "synthetic-result" };
      },
    });

    assert.equal(res.text, "done-from-ts");
    assert.equal(res.modelCalls, 2);
    assert.equal(res.calls, 3);
    assert.equal(toolCalls.length, 1);
    assert.equal(toolCalls[0].name, "lookup");
    assert.deepEqual(toolCalls[0].arguments, { query: "alpha" });
    assert.equal(res.usage.input_tokens, 250);
    assert.equal(res.usage.output_tokens, 50);
    assert.equal(res.usage.cache_read_tokens, 150);
    assert.equal(res.usage.cache_write_tokens, 40);
    assert.equal(res.usage.thinking_tokens, undefined);
    assert.equal(res.callUsage.length, 2);
  });

  it("carries a tool's error flag to the service", async () => {
    let seenResult: Record<string, unknown> | undefined;
    const res = await client.runAttempt({
      profile: "claude",
      image: DIGEST,
      input: {
        instructions: "Do research.",
        parts: ["Research"],
        model: "claude-sonnet-4-6",
        max_tokens: 4096,
        max_turns: 3,
        tools: [LOOKUP_TOOL],
      },
      model: (conv) => {
        const hist = (conv.History as Array<Record<string, unknown>> | null) ?? [];
        if (hist.length === 0) {
          return { call: { id: "call_ts_err", name: "lookup", arguments: { query: "alpha" } } };
        }
        seenResult = hist[0].Result as Record<string, unknown>;
        return { text: "handled" };
      },
      tool: () => ({ text: "lookup failed", isError: true }),
    });
    assert.equal(res.text, "handled");
    assert.equal(seenResult?.Text, "lookup failed");
    assert.equal(seenResult?.IsError, true);
  });

  it("refuses a limit or input number JSON would turn into null", async () => {
    const model = () => ({ text: "never" });
    const input = { instructions: "x", parts: ["x"], model: "claude-sonnet-4-6", max_tokens: 16, max_turns: 1 };
    const refused = (err: unknown) => err instanceof TetherError && err.code === "config" && err.notSent;
    for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      for (const field of ["max_lifetime", "max_model_calls", "max_output_tokens", "memory_bytes", "max_frame"] as const) {
        await assert.rejects(
          () => client.startAttempt({ profile: "claude", image: DIGEST, input, model, limits: { [field]: bad } }),
          refused,
          `attempt limits.${field}=${bad}`
        );
        await assert.rejects(
          () =>
            client.startSession({
              profile: "claude",
              image: DIGEST,
              input: { instructions: "x", model: "claude-sonnet-4-6", max_tokens: 16 },
              model: () => ({ answer: { text: "never" } }),
              limits: { [field]: bad },
            }),
          refused,
          `session limits.${field}=${bad}`
        );
      }
      await assert.rejects(
        () => client.startAttempt({ profile: "claude", image: DIGEST, input: { ...input, max_tokens: bad }, model }),
        refused,
        `input.max_tokens=${bad}`
      );
    }
  });

  it("leaves duration rules to the service and refuses only numbers JSON cannot carry", async () => {
    const input = { instructions: "x", parts: ["x"], model: "claude-sonnet-4-6", max_tokens: 16, max_turns: 1 };
    const model = () => ({ text: "never" });
    const session = { instructions: "x", model: "claude-sonnet-4-6", max_tokens: 16 };
    const sessionModel = () => ({ answer: { text: "never" } });
    const notStarted = (err: unknown) => err instanceof TetherError && err.notSent;
    for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, -1, 1.5]) {
      // NaN and the infinities never leave the client; -1 and 1.5 are sent as
      // given and the service refuses them. Either way nothing starts.
      const where = Number.isFinite(bad) ? ["config", "invalid_input"] : ["config"];
      const refused = (err: unknown) => notStarted(err) && where.includes((err as TetherError).code);
      for (const field of ["timeoutMs", "heartbeatMs", "leaseMs", "graceMs", "leaseCeilingMs"] as const) {
        await assert.rejects(
          () => client.startAttempt({ profile: "claude", image: DIGEST, input, model, [field]: bad }),
          refused,
          `${field}=${bad}`
        );
      }
      for (const field of ["timeoutMs", "leaseCeilingMs", "maxPauseMs"] as const) {
        await assert.rejects(
          () => client.startSession({ profile: "claude", image: DIGEST, input: session, model: sessionModel, [field]: bad }),
          refused,
          `session ${field}=${bad}`
        );
      }
    }
  });

  it("handles attempt question stop (G6)", async () => {
    const res = await client.runAttempt({
      profile: "claude",
      image: DIGEST,
      heartbeatMs: 100,
      leaseMs: 3000,
      graceMs: 300,
      input: {
        instructions: "Ask user.",
        parts: ["Need info"],
        model: "claude-sonnet-4-6",
        max_tokens: 1024,
        max_turns: 2,
        tools: [LOOKUP_TOOL],
      },
      model: () => ({
        call: { id: "call_q_ts", name: "lookup", arguments: { query: "ask" } },
      }),
      tool: () => ({ text: "question-posted", stop: true }),
    });
    assert.equal(res.stopped, true);
    assert.equal(res.modelCalls, 1);
  });

  it("refuses truncated B1 seed before launch and accepts valid forked seed", async () => {
    await assert.rejects(
      () =>
        client.runAttempt({
          profile: "claude",
          image: DIGEST,
          input: {
            instructions: "Help.",
            parts: ["Next"],
            seed: [
              { role: "user", text: "Hi" },
              {
                role: "assistant",
                tool_calls: [{ id: "s1", name: "lookup", arguments: { query: "x" } }],
              },
            ],
            model: "claude-sonnet-4-6",
            max_tokens: 1024,
            max_turns: 2,
            tools: [LOOKUP_TOOL],
          },
          model: () => ({ text: "unreachable" }),
          tool: () => ({ text: "unreachable" }),
        }),
      (err: unknown) => {
        assert.ok(err instanceof TetherError);
        assert.equal(err.code, "config");
        assert.equal(err.notSent, true);
        return true;
      }
    );

    const res = await client.runAttempt({
      profile: "claude",
      image: DIGEST,
      heartbeatMs: 100,
      leaseMs: 3000,
      graceMs: 300,
      input: {
        instructions: "Help.",
        parts: ["Continue"],
        seed: [
          { role: "user", text: "Prior question" },
          {
            role: "assistant",
            tool_calls: [{ id: "s1", name: "lookup", arguments: { query: "x" } }],
          },
          {
            role: "tool",
            tool_results: [{ call_id: "s1", content: { v: 1 } }],
          },
          { role: "assistant", text: "Prior answer" },
        ],
        model: "claude-sonnet-4-6",
        max_tokens: 1024,
        max_turns: 2,
        tools: [LOOKUP_TOOL],
      },
      model: (conv) => {
        const input = conv.Input as { seed?: unknown[] };
        assert.equal(input.seed?.length, 4);
        return { text: "continued-ts" };
      },
      tool: () => ({ text: "never" }),
    });
    assert.equal(res.text, "continued-ts");
  });

  it("revokes an active attempt without dispatching post-revoke tools", async () => {
    const modelEntered = createDeferred<void>();
    const releaseModel = createDeferred<void>();
    let toolRuns = 0;

    const handle = await client.startAttempt({
      profile: "claude",
      image: DIGEST,
      heartbeatMs: 100,
      leaseMs: 3000,
      graceMs: 300,
      input: {
        instructions: "Wait for revoke.",
        parts: ["Start"],
        model: "claude-sonnet-4-6",
        max_tokens: 1024,
        max_turns: 2,
        tools: [LOOKUP_TOOL],
      },
      model: async () => {
        modelEntered.resolve();
        await releaseModel.promise;
        return { call: { id: "c_rev_ts", name: "lookup", arguments: { query: "late" } } };
      },
      tool: () => {
        toolRuns++;
        return { text: "must-not-run" };
      },
    });

    await modelEntered.promise;
    await handle.revoke();
    releaseModel.resolve();

    await assert.rejects(
      () => handle.wait(),
      (err: unknown) => {
        assert.ok(err instanceof TetherError);
        assert.equal(err.code, "revoked");
        return true;
      }
    );
    assert.equal(toolRuns, 0);
  });

  it("revokes a run whose event stream is lost before the terminal event", async () => {
    const modelEntered = createDeferred<void>();
    const releaseModel = createDeferred<void>();
    type Stream = { promise: Promise<void>; abort: () => void };
    const internals = client as unknown as { streamEvents: (path: string, onEvent: (ev: Record<string, unknown>) => void) => Stream };
    const origStream = internals.streamEvents.bind(client);
    let abort = () => {};
    internals.streamEvents = (path, onEvent) => {
      const stream = origStream(path, onEvent);
      abort = stream.abort;
      return stream;
    };
    try {
      const handle = await client.startAttempt({
        profile: "claude",
        image: DIGEST,
        timeoutMs: 30000,
        heartbeatMs: 100,
        leaseMs: 3000,
        graceMs: 300,
        input: { instructions: "Wait for revoke.", parts: ["Start"], model: "claude-sonnet-4-6", max_tokens: 1024, max_turns: 2 },
        model: async () => {
          modelEntered.resolve();
          await releaseModel.promise;
          return { text: "late" };
        },
      });
      await modelEntered.promise;
      abort();
      await assert.rejects(() => handle.wait(), (err: unknown) => err instanceof TetherError);
      let status = await handle.status();
      for (let i = 0; i < 250 && status.status === "running"; i++) {
        await new Promise((r) => setTimeout(r, 20));
        status = await handle.status();
      }
      assert.notEqual(status.status, "running", "the run must not outlive its lost stream");
    } finally {
      delete (internals as { streamEvents?: unknown }).streamEvents;
      releaseModel.resolve();
    }
  });

  it("runs a multi-turn session with tools, pause/resume, cache usage, and clean terminate (no cancel)", async () => {
    const idleQueue: IdleEvent[] = [];
    const idleWaiters: Array<(ev: IdleEvent) => void> = [];
    const nextIdle = (): Promise<IdleEvent> => {
      const existing = idleQueue.shift();
      if (existing) return Promise.resolve(existing);
      return new Promise((res) => idleWaiters.push(res));
    };

    const toolCalls: Call[] = [];
    const attributions: string[] = [];
    let turnSeq = 0;

    const sess = await client.startSession({
      profile: "claude",
      image: DIGEST,
      heartbeatMs: 100,
      leaseMs: 3000,
      graceMs: 300,
      input: {
        instructions: "Assist across turns.",
        parts: ["First turn"],
        model: "claude-sonnet-4-6",
        allowed_models: ["claude-sonnet-4-6"],
        max_tokens: 2048,
        tools: [LOOKUP_TOOL],
      },
      model: (req) => {
        attributions.push(`${req.attribution.role}:${req.attribution.positive}`);
        turnSeq++;
        if (turnSeq === 1) {
          return {
            calls: [{ id: "call_ts_s1", name: "lookup", arguments: { query: "turn-one" } }],
            usage: {
              input_tokens: 80,
              output_tokens: 15,
              cache_read_tokens: 40,
              cache_write_tokens: 20,
              model: "claude-sonnet-4-6",
            },
          };
        }
        if (turnSeq === 2) {
          return {
            answer: {
              text: "turn-one-complete",
              usage: { input_tokens: 90, output_tokens: 25, cache_read_tokens: 60, model: "claude-sonnet-4-6" },
            },
          };
        }
        return {
          answer: {
            text: "turn-two-complete",
            usage: { input_tokens: 110, output_tokens: 30, cache_read_tokens: 80, model: "claude-sonnet-4-6" },
          },
        };
      },
      tool: (call) => {
        toolCalls.push(call);
        return { text: "session-tool-ok" };
      },
      onIdle: (ev) => {
        const waiter = idleWaiters.shift();
        if (waiter) waiter(ev);
        else idleQueue.push(ev);
      },
    });

    // SessionHandle has no cancel method: stop is host-only pause and end is clean shutdown.
    assert.equal("cancel" in sess, false);

    const ev1 = await nextIdle();
    assert.equal(ev1.last_message_id, 0);
    assert.equal(ev1.status, "completed");

    // Host-only pause -> sendMessage queues while paused -> resume drains -> Turn 2 completes.
    await sess.pause();
    let deliveredId: number | null = null;
    const sendPromise = sess.sendMessage(["Second turn follow-up"], true).then((id) => {
      deliveredId = id;
      return id;
    });
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(deliveredId, null, "message must stay queued while paused");

    await sess.resume();
    assert.equal(await sendPromise, 1);

    const ev2 = await nextIdle();
    assert.equal(ev2.last_message_id, 1);
    assert.equal(ev2.status, "completed");

    const res = await sess.terminate("completed");
    assert.equal(res.shutdownReason, "completed");
    assert.equal(res.modelCalls, 3);
    assert.equal(res.toolCalls, 1);
    assert.equal(res.messagesSent, 1);
    assert.equal(toolCalls.length, 1);
    assert.deepEqual(attributions, ["main:true", "main:true", "main:true"]);
    assert.equal(res.usage.input_tokens, 280);
    assert.equal(res.usage.output_tokens, 70);
    assert.equal(res.usage.cache_read_tokens, 180);
    assert.equal(res.usage.cache_write_tokens, 20);
    assert.equal(res.usage.thinking_tokens, undefined);
  });

  it("revokes an active session cleanly from TypeScript", async () => {
    const ready = createDeferred<IdleEvent>();
    const sess = await client.startSession({
      profile: "claude",
      image: DIGEST,
      heartbeatMs: 100,
      leaseMs: 3000,
      graceMs: 300,
      input: {
        instructions: "Assist.",
        parts: [],
        model: "claude-sonnet-4-6",
        allowed_models: ["claude-sonnet-4-6"],
        max_tokens: 1024,
      },
      model: () => ({ answer: { text: "ok" } }),
      onIdle: (ev) => ready.resolve(ev),
    });

    const ev = await ready.promise;
    assert.equal(ev.status, "ready");
    await sess.revoke();
    await assert.rejects(
      () => sess.wait(),
      (err: unknown) => {
        assert.ok(err instanceof TetherError);
        assert.equal(err.code, "revoked");
        assert.equal(err.notSent, true);
        return true;
      }
    );
  });

  it("sends a raw body and a structured answer together so the service refuses the pair", async () => {
    const sent: Array<Record<string, unknown>> = [];
    const origRequest = client.request.bind(client);
    client.request = (method: string, reqPath: string, body?: unknown) => {
      if (reqPath.includes("/callbacks/") && body && typeof body === "object") {
        sent.push(body as Record<string, unknown>);
      }
      return origRequest(method, reqPath, body);
    };
    try {
      const sess = await client.startSession({
        profile: "claude",
        image: DIGEST,
        timeoutMs: 10000,
        heartbeatMs: 100,
        leaseMs: 3000,
        graceMs: 300,
        input: {
          instructions: "Help.",
          parts: ["Hi"],
          model: "claude-sonnet-4-6",
          allowed_models: ["claude-sonnet-4-6"],
          max_tokens: 1024,
        },
        model: () => ({ rawBody: { id: "msg_raw" }, answer: { text: "structured" } }),
      });
      await assert.rejects(
        () => sess.wait(),
        (err: unknown) => err instanceof TetherError
      );
    } finally {
      client.request = origRequest;
    }
    const reply = sent.find((b) => b.session_response !== undefined);
    assert.ok(reply, "the model reply was sent");
    assert.deepEqual(Object.keys(reply), ["session_response"]);
    const sr = reply.session_response as Record<string, unknown>;
    assert.deepEqual(sr.RawBody, { id: "msg_raw" });
    assert.deepEqual(sr.Answer, { Text: "structured" });
  });

  it("blocks seeded tool call replay in session mode (B1 + G3)", async () => {
    let toolRuns = 0;
    const sess = await client.startSession({
      profile: "claude",
      image: DIGEST,
      heartbeatMs: 100,
      leaseMs: 3000,
      graceMs: 300,
      input: {
        instructions: "SESSION_REPLAY_SEEDED_TOOL",
        parts: ["Continue"],
        seed: [
          { role: "user", text: "Prior" },
          {
            role: "assistant",
            tool_calls: [{ id: "seed_ts_1", name: "lookup", arguments: { query: "alpha" } }],
          },
          {
            role: "tool",
            tool_results: [{ call_id: "seed_ts_1", text: "already-done" }],
          },
        ],
        model: "claude-sonnet-4-6",
        allowed_models: ["claude-sonnet-4-6"],
        max_tokens: 1024,
        tools: [LOOKUP_TOOL],
      },
      model: () => ({ answer: { text: "ok" } }),
      tool: () => {
        toolRuns++;
        return { text: "never" };
      },
    });

    await assert.rejects(
      () => sess.wait(),
      (err: unknown) => {
        assert.ok(err instanceof TetherError);
        assert.equal(err.code, "tool_refused");
        return true;
      }
    );
    assert.equal(toolRuns, 0);
  });

  it("keeps arbitrary callback exceptions host-side and sends only sanitized codes", async () => {
    const sentCallbackBodies: Array<Record<string, unknown>> = [];
    const origRequest = client.request.bind(client);
    client.request = (method: string, reqPath: string, body?: unknown) => {
      if (reqPath.includes("/callbacks/") && body && typeof body === "object") {
        sentCallbackBodies.push(body as Record<string, unknown>);
      }
      return origRequest(method, reqPath, body);
    };

    try {
      // 1. Attempt model arbitrary Error with credentials.
      const secretModel = "Bearer sk-ts-model-secret-11111";
      await assert.rejects(
        () =>
          client.runAttempt({
            profile: "claude",
            image: DIGEST,
            heartbeatMs: 100,
            leaseMs: 3000,
            graceMs: 300,
            input: {
              instructions: "Help.",
              parts: ["Hi"],
              model: "claude-sonnet-4-6",
              max_tokens: 1024,
              max_turns: 2,
            },
            model: () => {
              throw new Error(`provider failed: ${secretModel}`);
            },
          }),
        (err: unknown) => {
          assert.ok(err instanceof TetherError);
          assert.equal(err.code, "model_error");
          assert.ok(err.cause instanceof Error);
          assert.ok(err.cause.message.includes(secretModel));
          return true;
        }
      );

      // 2. Attempt tool arbitrary Error with credentials.
      const secretTool = "sk-ts-tool-secret-22222";
      await assert.rejects(
        () =>
          client.runAttempt({
            profile: "claude",
            image: DIGEST,
            heartbeatMs: 100,
            leaseMs: 3000,
            graceMs: 300,
            input: {
              instructions: "Help.",
              parts: ["Hi"],
              model: "claude-sonnet-4-6",
              max_tokens: 1024,
              max_turns: 2,
              tools: [LOOKUP_TOOL],
            },
            model: () => ({
              call: { id: "c_ts_err_tool", name: "lookup", arguments: { query: "x" } },
            }),
            tool: () => {
              throw new Error(`tool secret ${secretTool}`);
            },
          }),
        (err: unknown) => {
          assert.ok(err instanceof TetherError);
          assert.equal(err.code, "tool_refused");
          assert.ok(err.cause instanceof Error);
          assert.ok(err.cause.message.includes(secretTool));
          return true;
        }
      );

      // 3. Session CallbackError with secret message & notSent=true keeps message host-side.
      const secretCb = "sk-ts-cb-secret-33333";
      const sess1 = await client.startSession({
        profile: "claude",
        image: DIGEST,
        heartbeatMs: 100,
        leaseMs: 3000,
        graceMs: 300,
        input: {
          instructions: "Help.",
          parts: ["Hi"],
          model: "claude-sonnet-4-6",
          allowed_models: ["claude-sonnet-4-6"],
          max_tokens: 1024,
        },
        model: () => {
          throw new CallbackError({ message: `secret ${secretCb}`, notSent: true });
        },
      });
      await assert.rejects(
        () => sess1.wait(),
        (err: unknown) => {
          assert.ok(err instanceof TetherError);
          assert.equal(err.code, "model_error");
          assert.equal(err.notSent, true);
          assert.ok(err.cause instanceof CallbackError);
          assert.ok(err.cause.message.includes(secretCb));
          return true;
        }
      );

      // 4. Session tool arbitrary Error with credentials.
      const secretSTool = "sk-ts-stool-secret-44444";
      const sess2 = await client.startSession({
        profile: "claude",
        image: DIGEST,
        heartbeatMs: 100,
        leaseMs: 3000,
        graceMs: 300,
        input: {
          instructions: "Help.",
          parts: ["Hi"],
          model: "claude-sonnet-4-6",
          allowed_models: ["claude-sonnet-4-6"],
          max_tokens: 1024,
          tools: [LOOKUP_TOOL],
        },
        model: () => ({
          calls: [{ id: "c_ts_serr_tool", name: "lookup", arguments: { query: "x" } }],
        }),
        tool: () => {
          throw new Error(`session tool leak ${secretSTool}`);
        },
      });
      await assert.rejects(
        () => sess2.wait(),
        (err: unknown) => {
          assert.ok(err instanceof TetherError);
          assert.equal(err.code, "tool_refused");
          assert.ok(err.cause instanceof Error);
          assert.ok(err.cause.message.includes(secretSTool));
          return true;
        }
      );
    } finally {
      client.request = origRequest;
    }

    const errorPayloads = sentCallbackBodies
      .map((b) => b.error as Record<string, unknown> | undefined)
      .filter((e): e is Record<string, unknown> => e !== undefined);
    assert.equal(errorPayloads.length, 4);
    for (const errPayload of errorPayloads) {
      const serialized = JSON.stringify(errPayload);
      assert.equal(serialized.includes("secret"), false);
      assert.equal(serialized.includes("Bearer"), false);
      assert.equal("message" in errPayload, false);
      assert.ok(errPayload.code === "model_error" || errPayload.code === "tool_refused");
    }
  });

  it("answers a granted claim when the handler's answer or error cannot be handled", async () => {
    const withTimeout = <T>(p: Promise<T>, ms: number): Promise<T> =>
      Promise.race([p, new Promise<T>((_, reject) => setTimeout(() => reject(new Error("timed out")), ms).unref())]);
      await assert.rejects(
        () =>
          withTimeout(
            client.runAttempt({
              profile: "claude",
              image: DIGEST,
              heartbeatMs: 100,
              leaseMs: 3000,
              graceMs: 300,
              input: { instructions: "Help.", parts: ["Hi"], model: "claude-sonnet-4-6", max_tokens: 1024, max_turns: 2 },
              model: () => {
                return { text: 1n } as never;
              },
            }),
            3000
          ),
        (err: unknown) => err instanceof TetherError && err.code === "model_error",
        "unencodable answer"
      );
      await assert.rejects(
        () =>
          withTimeout(
            client.runAttempt({
              profile: "claude",
              image: DIGEST,
              heartbeatMs: 100,
              leaseMs: 3000,
              graceMs: 300,
              input: { instructions: "Help.", parts: ["Hi"], model: "claude-sonnet-4-6", max_tokens: 1024, max_turns: 2 },
              model: () => {
                const { proxy, revoke } = Proxy.revocable({}, {});
                revoke();
                throw proxy;
              },
            }),
            3000
          ),
        (err: unknown) => err instanceof TetherError && err.code === "model_error",
        "uninspectable rejection"
      );
      const attempt = (usage: unknown) =>
        withTimeout(
          client.runAttempt({
            profile: "claude",
            image: DIGEST,
            heartbeatMs: 100,
            leaseMs: 3000,
            graceMs: 300,
            input: { instructions: "Help.", parts: ["Hi"], model: "claude-sonnet-4-6", max_tokens: 1024, max_turns: 2 },
            model: () => ({ text: "done", usage }) as never,
          }),
          3000
        );
      await assert.rejects(
        () => attempt({ input_tokens: Number.NaN }),
        (err: unknown) => err instanceof TetherError && err.code === "model_error",
        "answer with a number JSON cannot carry"
      );
      // The answer is encoded once and those bytes are sent, so a value that
      // reads differently a second time cannot fail after the check passed
      // and leave the granted claim unanswered.
      let reads = 0;
      const shifting = {
        get input_tokens() {
          reads += 1;
          return reads === 1 ? 1 : Number.NaN;
        },
      };
      const res = await attempt(shifting);
      assert.equal(res.text, "done");
      assert.equal(reads, 1);
  });

  it("leaves callback submission outcomes to the service", async () => {
    const withTimeout = <T>(p: Promise<T>, ms: number): Promise<T> =>
      Promise.race([
        p,
        new Promise<never>((_, rej) =>
          setTimeout(() => rej(new Error(`timed out after ${ms}ms`)), ms)
        ),
      ]);

    // 1. Attempt model callback rejected by the service fails the run there; the client does not revoke.
    const h1 = await client.startAttempt({
      profile: "claude",
      image: DIGEST,
      timeoutMs: 60000,
      heartbeatMs: 100,
      leaseMs: 30000,
      graceMs: 300,
      input: {
        instructions: "Help.",
        parts: ["Hi"],
        model: "claude-sonnet-4-6",
        max_tokens: 1024,
        max_turns: 2,
      },
      model: () => {
        throw new CallbackError({ code: "bogus_code" as unknown as "config" });
      },
    });
    await assert.rejects(
      () => withTimeout(h1.wait(), 3000),
      (err: unknown) => {
        assert.ok(err instanceof TetherError);
        assert.equal(err.code, "model_error");
        assert.ok(err.cause instanceof CallbackError);
        return true;
      }
    );
    assert.equal((await h1.status()).status, "failed");

    // 2. Attempt tool callback rejected by the service fails the run there; the client does not revoke.
    const h2 = await client.startAttempt({
      profile: "claude",
      image: DIGEST,
      timeoutMs: 60000,
      heartbeatMs: 100,
      leaseMs: 30000,
      graceMs: 300,
      input: {
        instructions: "Help.",
        parts: ["Hi"],
        model: "claude-sonnet-4-6",
        max_tokens: 1024,
        max_turns: 2,
        tools: [LOOKUP_TOOL],
      },
      model: () => ({
        call: { id: "c_ts_sub_tool", name: "lookup", arguments: { query: "x" } },
      }),
      tool: () => {
        throw new CallbackError({ code: "bogus_tool_code" as unknown as "config" });
      },
    });
    await assert.rejects(
      () => withTimeout(h2.wait(), 3000),
      (err: unknown) => {
        assert.ok(err instanceof TetherError);
        assert.equal(err.code, "tool_refused");
        assert.ok(err.cause instanceof CallbackError);
        return true;
      }
    );
    assert.equal((await h2.status()).status, "failed");

    // 3. Session model callback rejected by the service fails the run there; the client does not revoke.
    const s1 = await client.startSession({
      profile: "claude",
      image: DIGEST,
      timeoutMs: 60000,
      heartbeatMs: 100,
      leaseMs: 30000,
      graceMs: 300,
      input: {
        instructions: "Help.",
        parts: ["Hi"],
        model: "claude-sonnet-4-6",
        allowed_models: ["claude-sonnet-4-6"],
        max_tokens: 1024,
      },
      model: () => {
        throw new CallbackError({ code: "bogus_sess_model" as unknown as "config" });
      },
    });
    await assert.rejects(
      () => withTimeout(s1.wait(), 3000),
      (err: unknown) => {
        assert.ok(err instanceof TetherError);
        assert.equal(err.code, "model_error");
        assert.ok(err.cause instanceof CallbackError);
        return true;
      }
    );
    assert.equal((await s1.status()).status, "failed");

    // 4. Session tool callback rejected by the service fails the run there; the client does not revoke.
    const s2 = await client.startSession({
      profile: "claude",
      image: DIGEST,
      timeoutMs: 60000,
      heartbeatMs: 100,
      leaseMs: 30000,
      graceMs: 300,
      input: {
        instructions: "Help.",
        parts: ["Hi"],
        model: "claude-sonnet-4-6",
        allowed_models: ["claude-sonnet-4-6"],
        max_tokens: 1024,
        tools: [LOOKUP_TOOL],
      },
      model: () => ({
        calls: [{ id: "c_ts_sub_stool", name: "lookup", arguments: { query: "x" } }],
      }),
      tool: () => {
        throw new CallbackError({ code: "bogus_sess_tool" as unknown as "config" });
      },
    });
    await assert.rejects(
      () => withTimeout(s2.wait(), 3000),
      (err: unknown) => {
        assert.ok(err instanceof TetherError);
        assert.equal(err.code, "tool_refused");
        assert.ok(err.cause instanceof CallbackError);
        return true;
      }
    );
    assert.equal((await s2.status()).status, "failed");

    // 5. A callback request the service never answered revokes the run and keeps the cause.
    const origRequest = client.request.bind(client);
    const revokePaths: string[] = [];
    client.request = (method: string, reqPath: string, body?: unknown) => {
      if (reqPath.includes("/callbacks/")) {
        return Promise.reject(new Error("socket reset during callback"));
      }
      if (reqPath.endsWith("/revoke")) {
        revokePaths.push(reqPath);
      }
      return origRequest(method, reqPath, body);
    };
    try {
      const h3 = await client.startAttempt({
        profile: "claude",
        image: DIGEST,
        timeoutMs: 60000,
        heartbeatMs: 100,
        leaseMs: 30000,
        graceMs: 300,
        input: {
          instructions: "Help.",
          parts: ["Hi"],
          model: "claude-sonnet-4-6",
          max_tokens: 1024,
          max_turns: 2,
        },
        model: () => ({ text: "ok" }),
      });
      await assert.rejects(
        () => withTimeout(h3.wait(), 3000),
        (err: unknown) => {
          assert.ok(err instanceof TetherError);
          assert.equal(err.code, "revoked");
          assert.ok(err.cause instanceof Error);
          assert.ok(err.cause.message.includes("socket reset"));
          return true;
        }
      );
      assert.equal(revokePaths.length, 1);
      assert.ok(revokePaths[0].endsWith(`/attempts/${h3.id}/revoke`));
    } finally {
      client.request = origRequest;
    }

    // 6. Late callback after clean terminate must NOT revoke or fail the terminal result.
    const modelEntered = createDeferred<void>();
    const releaseModel = createDeferred<void>();
    const terminateRevokes: string[] = [];
    client.request = (method: string, reqPath: string, body?: unknown) => {
      if (reqPath.endsWith("/revoke")) {
        terminateRevokes.push(reqPath);
      }
      return origRequest(method, reqPath, body);
    };
    try {
      const s3 = await client.startSession({
        profile: "claude",
        image: DIGEST,
        timeoutMs: 60000,
        heartbeatMs: 100,
        leaseMs: 30000,
        graceMs: 300,
        input: {
          instructions: "Help.",
          parts: ["Hi"],
          model: "claude-sonnet-4-6",
          allowed_models: ["claude-sonnet-4-6"],
          max_tokens: 1024,
        },
        model: async () => {
          modelEntered.resolve();
          await releaseModel.promise;
          return { answer: { text: "late" } };
        },
      });
      await modelEntered.promise;
      const res = await s3.terminate("completed");
      releaseModel.resolve();
      await new Promise((r) => setTimeout(r, 50));
      assert.equal(res.shutdownReason, "completed");
      const waitRes = await withTimeout(s3.wait(), 3000);
      assert.equal(waitRes.shutdownReason, "completed");
      assert.deepEqual(terminateRevokes, []);
    } finally {
      client.request = origRequest;
    }

    // 7. When the callback request and the fallback revoke both fail, wait() still unblocks.
    let h4Id = "";
    client.request = (method: string, reqPath: string, body?: unknown) => {
      if (reqPath.includes("/callbacks/")) {
        return Promise.reject(new Error("socket reset during callback"));
      }
      if (reqPath.endsWith("/revoke")) {
        return Promise.reject(new TetherError("internal", false, "revoke transport down"));
      }
      return origRequest(method, reqPath, body);
    };
    try {
      const h4 = await client.startAttempt({
        profile: "claude",
        image: DIGEST,
        timeoutMs: 60000,
        heartbeatMs: 100,
        leaseMs: 30000,
        graceMs: 300,
        input: {
          instructions: "Help.",
          parts: ["Hi"],
          model: "claude-sonnet-4-6",
          max_tokens: 1024,
          max_turns: 2,
        },
        model: () => ({ text: "ok" }),
      });
      h4Id = h4.id;
      await assert.rejects(
        () => withTimeout(h4.wait(), 3000),
        (err: unknown) => {
          assert.ok(err instanceof TetherError);
          assert.equal(err.code, "internal");
          assert.ok(err.cause instanceof Error);
          return true;
        }
      );
    } finally {
      client.request = origRequest;
      if (h4Id) {
        await origRequest("POST", `/v1/attempts/${h4Id}/revoke`).catch(() => {});
      }
    }
  });

  it("propagates truncated indicator across attempt, session, failed, terminate, and status paths", async () => {
    const harnessBin = process.env.TETHER_C1_HARNESS ?? path.join(tmpdir, "c1harness");
    const truncSock = path.join(tmpdir, "trunc.sock");
    const tproc = spawn(harnessBin, ["-socket", truncSock, "-max-event-bytes", "1024"], {
      stdio: ["ignore", "pipe", "pipe"],
    });
    const ready = createDeferred<void>();
    let outBuf = "";
    let errBuf = "";
    tproc.stdout?.setEncoding("utf8");
    tproc.stderr?.setEncoding("utf8");
    tproc.stdout?.on("data", (chunk: string) => {
      outBuf += chunk;
      if (outBuf.includes("READY")) ready.resolve();
    });
    tproc.stderr?.on("data", (chunk: string) => {
      errBuf += chunk;
    });
    tproc.on("exit", (code) => {
      if (!outBuf.includes("READY")) {
        ready.reject(new Error(`truncated harness exited early (${code}): ${errBuf}`));
      }
    });
    await ready.promise;

    try {
      const tclient = new AgentTetherClient(truncSock);

      // 1. Non-truncated attempt reports truncated=false.
      const nonTruncH = await tclient.startAttempt({
        profile: "claude",
        image: DIGEST,
        timeoutMs: 10000,
        heartbeatMs: 100,
        leaseMs: 5000,
        graceMs: 300,
        input: {
          instructions: "Help.",
          parts: ["Hi"],
          model: "claude-sonnet-4-6",
          max_tokens: 1024,
          max_turns: 2,
        },
        model: () => ({
          text: "short",
          usage: { input_tokens: 10, output_tokens: 5, model: "claude-sonnet-4-6" },
        }),
      });
      const nonTruncRes = await nonTruncH.wait();
      assert.equal(nonTruncRes.truncated, false);
      assert.equal(Boolean((await nonTruncH.status()).truncated), false);

      // 2. Truncated completed attempt propagates truncated=true to result and status.
      const truncAttH = await tclient.startAttempt({
        profile: "claude",
        image: DIGEST,
        timeoutMs: 10000,
        heartbeatMs: 100,
        leaseMs: 5000,
        graceMs: 300,
        input: {
          instructions: "Help.",
          parts: ["Big"],
          model: "claude-sonnet-4-6",
          max_tokens: 1024,
          max_turns: 2,
        },
        model: () => ({
          text: "alpha-β-".repeat(400),
          usage: { input_tokens: 100, output_tokens: 40, cache_read_tokens: 20, model: "claude-sonnet-4-6" },
        }),
      });
      const truncAttRes = await truncAttH.wait();
      assert.equal(truncAttRes.truncated, true);
      assert.equal(truncAttRes.usage.input_tokens, 100);
      assert.equal((await truncAttH.status()).truncated, true);

      // 3. Truncated failed attempt propagates truncated=true to TetherError.result and status.
      let failTurns = 0;
      const truncFailH = await tclient.startAttempt({
        profile: "claude",
        image: DIGEST,
        timeoutMs: 10000,
        heartbeatMs: 100,
        leaseMs: 5000,
        graceMs: 300,
        input: {
          instructions: "Help.",
          parts: ["Loop"],
          model: "claude-sonnet-4-6",
          max_tokens: 1024,
          max_turns: 20,
          tools: [LOOKUP_TOOL],
        },
        model: () => {
          failTurns++;
          if (failTurns <= 12) {
            return {
              call: { id: `c_${failTurns}`, name: "lookup", arguments: { query: `q${failTurns}` } },
              usage: { input_tokens: 10, output_tokens: 5, model: "claude-sonnet-4-6-20260201" },
            };
          }
          throw new CallbackError({ code: "model_error", message: "provider fail" });
        },
        tool: () => ({ text: "ok" }),
      });
      await assert.rejects(
        () => truncFailH.wait(),
        (err: unknown) => {
          assert.ok(err instanceof TetherError);
          assert.equal(err.code, "model_error");
          const res = err.result as { truncated?: boolean; usage?: { input_tokens?: number } };
          assert.equal(res.truncated, true);
          assert.equal(res.usage?.input_tokens, 120);
          return true;
        }
      );
      assert.equal((await truncFailH.status()).truncated, true);

      // 4. Truncated completed session propagates truncated=true to terminate(), wait(), and status().
      const idleReady = createDeferred<IdleEvent>();
      let sessCalls = 0;
      const sessH = await tclient.startSession({
        profile: "claude",
        image: DIGEST,
        timeoutMs: 10000,
        heartbeatMs: 100,
        leaseMs: 5000,
        graceMs: 300,
        input: {
          instructions: "Help.",
          parts: ["Go"],
          model: "claude-sonnet-4-6",
          allowed_models: ["claude-sonnet-4-6"],
          max_tokens: 1024,
          tools: [LOOKUP_TOOL],
        },
        model: () => {
          sessCalls++;
          if (sessCalls <= 12) {
            return {
              calls: [{ id: `sc_${sessCalls}`, name: "lookup", arguments: { query: `s${sessCalls}` } }],
              usage: { input_tokens: 10, output_tokens: 5, model: "claude-sonnet-4-6-20260201" },
            };
          }
          return {
            answer: { text: "done" },
            usage: { input_tokens: 10, output_tokens: 5, model: "claude-sonnet-4-6-20260201" },
          };
        },
        tool: () => ({ text: "ok" }),
        onIdle: (ev) => idleReady.resolve(ev),
      });
      await idleReady.promise;
      const termRes = await sessH.terminate("completed");
      const waitRes = await sessH.wait();
      assert.equal(termRes.truncated, true);
      assert.equal(waitRes.truncated, true);
      assert.equal(termRes.usage.input_tokens, 130);
      assert.equal(waitRes.usage.input_tokens, 130);
      assert.equal((await sessH.status()).truncated, true);

      // 5. Truncated failed session propagates truncated=true to TetherError.result and status().
      let failSessCalls = 0;
      const failSessH = await tclient.startSession({
        profile: "claude",
        image: DIGEST,
        timeoutMs: 10000,
        heartbeatMs: 100,
        leaseMs: 5000,
        graceMs: 300,
        input: {
          instructions: "Help.",
          parts: ["Go"],
          model: "claude-sonnet-4-6",
          allowed_models: ["claude-sonnet-4-6"],
          max_tokens: 1024,
          tools: [LOOKUP_TOOL],
        },
        model: () => {
          failSessCalls++;
          if (failSessCalls <= 12) {
            return {
              calls: [{ id: `fsc_${failSessCalls}`, name: "lookup", arguments: { query: `f${failSessCalls}` } }],
              usage: { input_tokens: 10, output_tokens: 5, model: "claude-sonnet-4-6-20260201" },
            };
          }
          throw new CallbackError({ code: "model_error", message: "boom" });
        },
        tool: () => ({ text: "ok" }),
      });
      await assert.rejects(
        () => failSessH.wait(),
        (err: unknown) => {
          assert.ok(err instanceof TetherError);
          assert.equal(err.code, "model_error");
          const res = err.result as { truncated?: boolean; usage?: { input_tokens?: number } };
          assert.equal(res.truncated, true);
          assert.equal(res.usage?.input_tokens, 120);
          return true;
        }
      );
      assert.equal((await failSessH.status()).truncated, true);
    } finally {
      if (tproc.exitCode === null) {
        tproc.kill("SIGTERM");
        await new Promise<void>((res) => {
          const t = setTimeout(() => {
            tproc.kill("SIGKILL");
            res();
          }, 3000);
          tproc.once("exit", () => {
            clearTimeout(t);
            res();
          });
        });
      }
    }
  });

  it("never starts a callback whose claim the service refuses after revoke", async () => {
    const origRequest = client.request.bind(client);
    const claimHeld = createDeferred<void>();
    const releaseClaim = createDeferred<void>();
    const toolCalls: Call[] = [];
    client.request = async (method: string, reqPath: string, body?: unknown) => {
      if (reqPath.endsWith("/claim") && toolCalls.length === 0 && modelDone) {
        claimHeld.resolve();
        await releaseClaim.promise;
      }
      return origRequest(method, reqPath, body);
    };
    let modelDone = false;
    try {
      const sess = await client.startSession({
        profile: "claude",
        image: DIGEST,
        timeoutMs: 30000,
        heartbeatMs: 100,
        leaseMs: 15000,
        graceMs: 300,
        input: {
          instructions: "Help.",
          parts: ["Go"],
          model: "claude-sonnet-4-6",
          allowed_models: ["claude-sonnet-4-6"],
          max_tokens: 1024,
          tools: [LOOKUP_TOOL],
        },
        model: () => {
          modelDone = true;
          return { calls: [{ id: "c_ts_claim", name: "lookup", arguments: { query: "queued" } }] };
        },
        tool: (call) => {
          toolCalls.push(call);
          return { text: "should-not-run" };
        },
      });
      // The tool callback is delivered but has not started when the run is revoked.
      await claimHeld.promise;
      await sess.revoke();
      releaseClaim.resolve();
      await assert.rejects(
        () => sess.wait(),
        (err: unknown) => err instanceof TetherError && err.code === "revoked"
      );
      await new Promise((r) => setTimeout(r, 50));
      assert.equal(toolCalls.length, 0, "tool callback must not start after revoke");
    } finally {
      releaseClaim.resolve();
      client.request = origRequest;
    }
  });

  it("requires I-JSON tool arguments so Go refuses numbers JSON.parse would alter (G3)", async () => {
    const origRequest = client.request.bind(client);
    const starts: Record<string, unknown>[] = [];
    client.request = (method: string, reqPath: string, body?: unknown) => {
      if (reqPath === "/v1/attempts" || reqPath === "/v1/sessions") {
        starts.push(body as Record<string, unknown>);
        return Promise.reject(new TetherError("config", true, "stop before launch"));
      }
      return origRequest(method, reqPath, body);
    };
    try {
      const input = { instructions: "Help.", parts: ["Hi"], model: "claude-sonnet-4-6", max_tokens: 1024 };
      await assert.rejects(() =>
        client.startAttempt({ profile: "claude", image: DIGEST, input: { ...input, max_turns: 1 }, model: () => ({}) })
      );
      await assert.rejects(() =>
        client.startSession({
          profile: "claude",
          image: DIGEST,
          input: { ...input, allowed_models: ["claude-sonnet-4-6"] },
          model: () => ({}),
        })
      );
      assert.equal(starts.length, 2);
      for (const body of starts) assert.equal(body.ijson_tool_arguments, true);
    } finally {
      client.request = origRequest;
    }
  });

  it("routes a rejected or throwing onIdle through the run's error path", async () => {
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown): void => {
      unhandled.push(reason);
    };
    process.on("unhandledRejection", onUnhandled);
    try {
      for (const onIdle of [
        async (_: IdleEvent): Promise<void> => {
          throw new Error("idle handler bug");
        },
        (_: IdleEvent): void => {
          throw new Error("idle handler bug");
        },
      ]) {
        const sess = await client.startSession({
          profile: "claude",
          image: DIGEST,
          timeoutMs: 30000,
          heartbeatMs: 100,
          leaseMs: 15000,
          graceMs: 300,
          input: {
            instructions: "Help.",
            parts: ["Hi"],
            model: "claude-sonnet-4-6",
            allowed_models: ["claude-sonnet-4-6"],
            max_tokens: 1024,
          },
          model: () => ({ answer: { text: "done" } }),
          onIdle,
        });
        await assert.rejects(
          () => sess.wait(),
          (err: unknown) => {
            assert.ok(err instanceof TetherError);
            assert.equal(err.code, "revoked");
            assert.ok(err.cause instanceof Error && err.cause.message === "idle handler bug");
            return true;
          }
        );
        assert.ok(sess.callbackError instanceof Error);
      }
      await new Promise((r) => setTimeout(r, 50));
      assert.deepEqual(unhandled, []);
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }
  });
});
