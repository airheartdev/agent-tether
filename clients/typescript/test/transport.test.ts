import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";

import { AgentTetherClient, TetherError } from "../src/index.ts";

/** Serves one canned raw HTTP response per connection, then drops the socket. */
async function withBrokenServer(response: string, run: (client: AgentTetherClient) => Promise<void>): Promise<void> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "at-ts-"));
  const sock = path.join(dir, "s.sock");
  const server = net.createServer((conn) => {
    conn.once("data", () => {
      conn.write(response, () => conn.destroy());
    });
    conn.on("error", () => {});
  });
  await new Promise<void>((resolve) => server.listen(sock, resolve));
  try {
    await run(new AgentTetherClient(sock));
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

describe("TypeScript C1 client transport", () => {
  // A callback claim or submission must settle when the connection breaks
  // after the response headers, or the service waits forever on a callback
  // the client believes is still in flight.
  it("rejects a request whose response body is cut short", async () => {
    const truncated = 'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 64\r\n\r\n{"ok":';
    await withBrokenServer(truncated, async (client) => {
      await assert.rejects(
        () => client.request("POST", "/v1/attempts/a/callbacks/cb_1/claim", {}),
        (err: unknown) =>
          // A cause marks a transport failure, which fails the run; a service refusal has none.
          err instanceof TetherError && err.code === "internal" && !err.notSent && err.cause instanceof Error
      );
    });
  });

  it("rejects an error response whose body is cut short", async () => {
    const truncated = 'HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nContent-Length: 64\r\n\r\n{"error":';
    await withBrokenServer(truncated, async (client) => {
      await assert.rejects(
        () => client.request("GET", "/v1/health"),
        (err: unknown) => err instanceof TetherError && err.code === "internal" && err.cause instanceof Error
      );
    });
  });
  // C7: the terminal event is the run's outcome. A connection that drops after
  // the event was read, before the response body ends, must not replace the
  // result (and its usage) with a transport error.
  it("keeps a terminal outcome it already read when the stream then fails", async () => {
    for (const terminal of [
      { type: "completed", attempt_result: { Text: "done", ModelCalls: 1 } },
      { type: "failed", error: { code: "model_error" }, attempt_result: { ModelCalls: 1 } },
    ]) {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), "at-ts-"));
      const sock = path.join(dir, "s.sock");
      const server = net.createServer((conn) => {
        conn.on("error", () => {});
        conn.once("data", (data) => {
          const head = data.toString();
          if (head.startsWith("POST /v1/attempts ")) {
            const body = JSON.stringify({ id: "att_1", status: "running" });
            conn.end(`HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n${body}`);
          } else if (head.startsWith("GET /v1/attempts/att_1/events")) {
            const line = JSON.stringify(terminal) + "\n";
            // A chunked body that is never terminated: the socket is destroyed.
            conn.write(
              `HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\n\r\n${line.length.toString(16)}\r\n${line}\r\n`,
              () => setTimeout(() => conn.destroy(), 50)
            );
          } else {
            conn.end("HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
          }
        });
      });
      await new Promise<void>((resolve) => server.listen(sock, resolve));
      try {
        const client = new AgentTetherClient(sock);
        const handle = await client.startAttempt({
          profile: "claude",
          image: "sha256:" + "a".repeat(64),
          input: { instructions: "x", parts: ["x"], model: "claude-sonnet-4-6", max_tokens: 16, max_turns: 1 },
          model: () => ({ text: "never" }),
        });
        if (terminal.type === "completed") {
          const res = await handle.wait();
          assert.equal(res.text, "done");
          assert.equal(res.modelCalls, 1);
        } else {
          await assert.rejects(
            () => handle.wait(),
            (err: unknown) => err instanceof TetherError && err.code === "model_error" && (err.result as { modelCalls?: number }).modelCalls === 1
          );
        }
      } finally {
        await new Promise<void>((resolve) => server.close(() => resolve()));
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  });
  // A service that accepts a request and never finishes answering must not
  // hold the caller: wait() settles only after its cleanup requests do. The
  // limit is on the whole request, whether the service is silent or trickles
  // a response that never ends.
  it("fails a request the service never finishes answering", async () => {
    for (const trickle of [false, true]) {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), "at-ts-"));
      const sock = path.join(dir, "s.sock");
      const open: net.Socket[] = [];
      const timers: NodeJS.Timeout[] = [];
      const server = net.createServer((conn) => {
        open.push(conn);
        conn.on("error", () => {});
        if (!trickle) return;
        conn.once("data", () => {
          conn.write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n");
          timers.push(setInterval(() => conn.writable && conn.write("1\r\n \r\n"), 20));
        });
      });
      await new Promise<void>((resolve) => server.listen(sock, resolve));
      try {
        const started = Date.now();
        await assert.rejects(
          () => new AgentTetherClient(sock, 150).request("POST", "/v1/attempts/a/revoke"),
          (err: unknown) =>
            err instanceof TetherError &&
            err.code === "internal" &&
            err.cause instanceof Error &&
            /no complete answer within 150 ms/.test(err.cause.message),
          `trickle=${trickle}`
        );
        assert.ok(Date.now() - started < 5000);
      } finally {
        for (const t of timers) clearInterval(t);
        for (const conn of open) conn.destroy();
        await new Promise<void>((resolve) => server.close(() => resolve()));
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  // C7: the failure that made the client revoke is the cause wait() reports.
  // An earlier handler error the run survived stays on callbackError and is
  // not blamed for the run's end.
  it("reports the run-ending failure as the cause over an earlier handler error", async () => {
    // A handler may throw anything, null included.
    for (const idleFailure of [new Error("idle handler bug"), null]) await causeCase(idleFailure, false);
  });

  // When the revoke fails too, the client aborts the stream. The stream's
  // error is then a consequence, and the handler failure is still the cause.
  it("reports the run-ending failure as the cause when it had to abort the stream", async () => {
    await causeCase(new Error("idle handler bug"), true);
  });

  async function causeCase(idleFailure: unknown, revokeFails: boolean): Promise<void> {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "at-ts-"));
    const sock = path.join(dir, "s.sock");
    let stream: http.ServerResponse | undefined;
    const send = (ev: unknown): void => {
      stream?.write(JSON.stringify(ev) + "\n");
    };
    const server = http.createServer((req, res) => {
      req.resume();
      req.on("end", () => {
        const url = req.url ?? "";
        const json = (status: number, body: unknown): void => {
          res.writeHead(status, { "Content-Type": "application/json" });
          res.end(JSON.stringify(body));
        };
        if (req.method === "POST" && url === "/v1/sessions") {
          json(201, { id: "ses_1", status: "running" });
        } else if (url.startsWith("/v1/sessions/ses_1/events")) {
          res.writeHead(200, { "Content-Type": "application/x-ndjson" });
          stream = res;
          send({ type: "model_callback", callback_id: "cb_1" });
        } else if (url === "/v1/sessions/ses_1/callbacks/cb_1/claim") {
          json(200, {});
        } else if (url === "/v1/sessions/ses_1/callbacks/cb_1") {
          // The session survives the failed model call and goes idle.
          json(200, {});
          send({ type: "idle", idle: {} });
        } else if (url === "/v1/sessions/ses_1/revoke" && revokeFails) {
          json(500, { error: { code: "internal" } });
        } else if (url === "/v1/sessions/ses_1/revoke") {
          json(200, {});
          send({ type: "failed", error: { code: "revoked" }, session_result: {} });
          stream?.end();
        } else if (url === "/v1/sessions/ses_1/terminate") {
          json(200, { status: "failed", error: { code: "revoked" }, session_result: {} });
        } else {
          json(409, { error: { code: "session_closed" } });
        }
      });
    });
    await new Promise<void>((resolve) => server.listen(sock, resolve));
    try {
      const sess = await new AgentTetherClient(sock).startSession({
        profile: "claude",
        image: "sha256:" + "a".repeat(64),
        input: { instructions: "x", model: "claude-sonnet-4-6", max_tokens: 16 },
        model: () => {
          throw new Error("earlier, survived");
        },
        onIdle: () => {
          throw idleFailure;
        },
      });
      await assert.rejects(
        () => sess.wait(),
        (err: unknown) =>
          err instanceof TetherError && err.cause === idleFailure && (revokeFails || err.code === "revoked"),
        String(idleFailure)
      );
      assert.ok(sess.callbackError instanceof Error && sess.callbackError.message === "earlier, survived");
      // terminate() names the same cause as wait().
      await assert.rejects(
        () => sess.terminate(),
        (err: unknown) => err instanceof TetherError && err.cause === idleFailure
      );
    } finally {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
  // C7: a handler that fails after the run has ended is kept on
  // callbackError and is not made the cause of an end it did not bring about,
  // from wait() or from terminate().
  it("does not blame a handler that fails after the run has ended", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "at-ts-"));
    const sock = path.join(dir, "s.sock");
    const failed = { status: "failed", type: "failed", error: { code: "lease_expired" }, session_result: {} };
    const revokes: string[] = [];
    const server = http.createServer((req, res) => {
      req.resume();
      req.on("end", () => {
        const url = req.url ?? "";
        if (req.method === "POST" && url === "/v1/sessions") {
          res.writeHead(201, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ id: "ses_1", status: "running" }));
        } else if (url.startsWith("/v1/sessions/ses_1/events")) {
          res.writeHead(200, { "Content-Type": "application/x-ndjson" });
          res.end(JSON.stringify({ type: "idle", idle: {} }) + "\n" + JSON.stringify(failed) + "\n");
        } else {
          if (url.endsWith("/revoke")) revokes.push(url);
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify(failed));
        }
      });
    });
    await new Promise<void>((resolve) => server.listen(sock, resolve));
    try {
      let release = (): void => {};
      const gate = new Promise<void>((resolve) => (release = resolve));
      const late = new Error("failed after the run ended");
      const sess = await new AgentTetherClient(sock).startSession({
        profile: "claude",
        image: "sha256:" + "a".repeat(64),
        input: { instructions: "x", model: "claude-sonnet-4-6", max_tokens: 16 },
        model: () => ({ answer: { text: "never" } }),
        onIdle: async () => {
          await gate;
          throw late;
        },
      });
      const ended = (err: unknown): boolean =>
        err instanceof TetherError && err.code === "lease_expired" && err.cause === undefined;
      await assert.rejects(() => sess.wait(), ended);
      release();
      await new Promise((r) => setTimeout(r, 50));
      assert.equal(sess.callbackError, late);
      assert.deepEqual(revokes, [], "a failure after the end revokes nothing");
      await assert.rejects(() => sess.wait(), ended);
      await assert.rejects(() => sess.terminate(), ended);
    } finally {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
  // C7: a stream that breaks is reported with the cause the client had fixed,
  // here a handler error the run had survived.
  it("reports the kept handler error as the cause when the stream breaks", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "at-ts-"));
    const sock = path.join(dir, "s.sock");
    const server = http.createServer((req, res) => {
      req.resume();
      req.on("end", () => {
        const url = req.url ?? "";
        const json = (status: number, body: unknown): void => {
          res.writeHead(status, { "Content-Type": "application/json" });
          res.end(JSON.stringify(body));
        };
        if (req.method === "POST" && url === "/v1/sessions") {
          json(201, { id: "ses_1", status: "running" });
        } else if (url.startsWith("/v1/sessions/ses_1/events")) {
          res.writeHead(200, { "Content-Type": "application/x-ndjson" });
          res.write(JSON.stringify({ type: "model_callback", callback_id: "cb_1" }) + "\n");
          streams.push(res);
        } else if (url === "/v1/sessions/ses_1/callbacks/cb_1") {
          // The submission is accepted, then the event connection drops.
          json(200, {});
          for (const stream of streams) stream.destroy();
        } else {
          json(200, {});
        }
      });
    });
    const streams: http.ServerResponse[] = [];
    await new Promise<void>((resolve) => server.listen(sock, resolve));
    try {
      const kept = new Error("handler error the run survived");
      const sess = await new AgentTetherClient(sock).startSession({
        profile: "claude",
        image: "sha256:" + "a".repeat(64),
        input: { instructions: "x", model: "claude-sonnet-4-6", max_tokens: 16 },
        model: () => {
          throw kept;
        },
      });
      await assert.rejects(
        () => sess.wait(),
        (err: unknown) => err instanceof TetherError && err.code === "internal" && err.cause === kept
      );
    } finally {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
  // A limit a timer cannot hold would become 1 ms and fail every request.
  it("refuses a request limit a timer cannot hold", () => {
    for (const bad of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 2_147_483_648]) {
      assert.throws(
        () => new AgentTetherClient("/tmp/unused.sock", bad),
        (err: unknown) => err instanceof TetherError && err.code === "config" && err.notSent,
        String(bad)
      );
    }
    assert.equal(new AgentTetherClient("/tmp/unused.sock", 2_147_483_647).timeoutMs, 2_147_483_647);
  });
});
