import http from "node:http";
import { CallbackError, TetherError } from "./errors.ts";
import type { ErrorCode } from "./errors.ts";
import type {
  Answer,
  AttemptInput,
  AttemptResult,
  Call,
  CallUsage,
  ExitEvidence,
  IdleEvent,
  Limits,
  SessionInput,
  SessionModelRequest,
  SessionModelResponse,
  SessionResult,
  ShutdownReason,
  StatusResponse,
  ToolResult,
  UsageTotals,
} from "./types.ts";

interface WireErrorBody {
  error?: { code?: ErrorCode; not_sent?: boolean };
  message?: string;
}

function serializeAnswer(ans: Answer): Record<string, unknown> {
  const out: Record<string, unknown> = { Text: ans.text ?? "" };
  if (ans.call !== undefined) out.Call = ans.call;
  if (ans.usage !== undefined) out.Usage = ans.usage;
  return out;
}

function serializeToolResult(tr: ToolResult): Record<string, unknown> {
  const out: Record<string, unknown> = { Text: tr.text ?? "", Stop: Boolean(tr.stop) };
  if (tr.isError) out.IsError = true;
  return out;
}

function serializeSessionResponse(resp: SessionModelResponse): Record<string, unknown> {
  // Every part set is sent, and each part has one place: inside
  // session_response. The service refuses a raw body together with an answer
  // or calls as ambiguous; this side never picks one.
  const sr: Record<string, unknown> = {};
  if (resp.answer !== undefined) sr.Answer = serializeAnswer(resp.answer);
  if (resp.calls !== undefined) sr.Calls = resp.calls;
  if (resp.rawBody !== undefined) sr.RawBody = resp.rawBody;
  if (resp.usage !== undefined) sr.Usage = resp.usage;
  return { session_response: sr };
}

function parseAttemptResult(raw: Record<string, unknown> | undefined, truncated = false): AttemptResult {
  const r = raw ?? {};
  return {
    text: String(r.Text ?? ""),
    stopped: Boolean(r.Stopped),
    calls: Number(r.Calls ?? 0),
    modelCalls: Number(r.ModelCalls ?? 0),
    leaseRenewals: Number(r.LeaseRenewals ?? 0),
    reason: String(r.Reason ?? ""),
    evidence: (r.Evidence as ExitEvidence | null) ?? null,
    late: Number(r.Late ?? 0),
    egress: Number(r.Egress ?? 0),
    usage: (r.Usage as UsageTotals) ?? {},
    callUsage: (r.CallUsage as CallUsage[]) ?? [],
    truncated: Boolean(truncated || r.Truncated || r.truncated),
  };
}

function parseSessionResult(raw: Record<string, unknown> | undefined, truncated = false): SessionResult {
  const r = raw ?? {};
  return {
    shutdownReason: String(r.ShutdownReason ?? ""),
    calls: Number(r.Calls ?? 0),
    modelCalls: Number(r.ModelCalls ?? 0),
    toolCalls: Number(r.ToolCalls ?? 0),
    messagesSent: Number(r.MessagesSent ?? 0),
    leaseRenewals: Number(r.LeaseRenewals ?? 0),
    reason: String(r.Reason ?? ""),
    evidence: (r.Evidence as ExitEvidence | null) ?? null,
    late: Number(r.Late ?? 0),
    egress: Number(r.Egress ?? 0),
    usage: (r.Usage as UsageTotals) ?? {},
    callUsage: (r.CallUsage as CallUsage[]) ?? [],
    truncated: Boolean(truncated || r.Truncated || r.truncated),
  };
}

export interface AttemptOptions {
  profile: string;
  image: string;
  input: AttemptInput;
  model: (conversation: Record<string, unknown>) => Promise<Answer> | Answer;
  tool?: (call: Call) => Promise<ToolResult> | ToolResult;
  runtime?: "runc" | "runsc";
  timeoutMs?: number;
  heartbeatMs?: number;
  leaseMs?: number;
  graceMs?: number;
  leaseCeilingMs?: number;
  limits?: Limits;
}

export interface SessionOptions {
  profile: string;
  image: string;
  input: SessionInput;
  model: (req: SessionModelRequest) => Promise<SessionModelResponse> | SessionModelResponse;
  tool?: (call: Call) => Promise<ToolResult> | ToolResult;
  onIdle?: (ev: IdleEvent) => void | Promise<void>;
  runtime?: "runc" | "runsc";
  timeoutMs?: number;
  heartbeatMs?: number;
  leaseMs?: number;
  graceMs?: number;
  leaseCeilingMs?: number;
  maxPauseMs?: number;
  limits?: Limits;
}

type WireTerminalError = { code?: ErrorCode; not_sent?: boolean } | undefined;

/**
 * RunErrors is what a run's stream knows about this side's failures.
 * cause() is the cause of the run's end. end() fixes it; it is called at the
 * first point the run's outcome becomes known (the terminal stream event, the
 * stream ending, the answer to terminate(), or a status() that reports the
 * run over), so a handler that fails after that is only kept on callbackError.
 */
interface RunErrors {
  callbackError(): unknown;
  cause(): unknown;
  end(): void;
}

const noRunErrors: RunErrors = { callbackError: () => undefined, cause: () => undefined, end: () => {} };

function endIfOver(status: StatusResponse, errors: RunErrors): StatusResponse {
  if (status.status === "completed" || status.status === "failed") errors.end();
  return status;
}

export class AttemptHandle {
  readonly id: string;
  private readonly client: AgentTetherClient;
  private readonly completion: Promise<AttemptResult>;
  private readonly errors: RunErrors;

  constructor(client: AgentTetherClient, id: string, completion: Promise<AttemptResult>, errors: RunErrors = noRunErrors) {
    this.client = client;
    this.id = id;
    this.completion = completion;
    this.errors = errors;
  }

  /** First host-side callback exception retained locally (never sent to service). */
  get callbackError(): unknown {
    return this.errors.callbackError();
  }

  async revoke(): Promise<void> {
    await this.client.request("POST", `/v1/attempts/${this.id}/revoke`);
  }

  async status(): Promise<StatusResponse> {
    const status = (await this.client.request("GET", `/v1/attempts/${this.id}`)) as unknown as StatusResponse;
    return endIfOver(status, this.errors);
  }

  wait(): Promise<AttemptResult> {
    return this.completion;
  }
}

export class SessionHandle {
  readonly id: string;
  private readonly client: AgentTetherClient;
  private readonly completion: Promise<SessionResult>;
  private readonly errors: RunErrors;

  constructor(client: AgentTetherClient, id: string, completion: Promise<SessionResult>, errors: RunErrors = noRunErrors) {
    this.client = client;
    this.id = id;
    this.completion = completion;
    this.errors = errors;
  }

  /** First host-side callback exception retained locally (never sent to service). */
  get callbackError(): unknown {
    return this.errors.callbackError();
  }

  async sendMessage(parts: string[], cleanTurnBoundary = false): Promise<number> {
    const payload: Record<string, unknown> = { parts };
    if (cleanTurnBoundary) payload.clean_turn_boundary = true;
    const data = await this.client.request("POST", `/v1/sessions/${this.id}/messages`, payload);
    return Number(data.message_id);
  }

  async pause(): Promise<void> {
    await this.client.request("POST", `/v1/sessions/${this.id}/pause`);
  }

  async resume(): Promise<void> {
    await this.client.request("POST", `/v1/sessions/${this.id}/resume`);
  }

  async terminate(reason?: ShutdownReason): Promise<SessionResult> {
    const payload = reason ? { reason } : undefined;
    const data = await this.client.request("POST", `/v1/sessions/${this.id}/terminate`, payload);
    // The answer is the session's outcome, whichever of it and the terminal
    // stream event arrives first.
    this.errors.end();
    const result = parseSessionResult(
      data.session_result as Record<string, unknown> | undefined,
      Boolean(data.truncated)
    );
    if (data.status === "failed") {
      const errObj = (data.error as WireTerminalError) ?? {};
      throw new TetherError(
        errObj.code ?? "internal",
        Boolean(errObj.not_sent),
        undefined,
        result,
        this.errors.cause()
      );
    }
    return result;
  }

  async revoke(): Promise<void> {
    await this.client.request("POST", `/v1/sessions/${this.id}/revoke`);
  }

  async status(): Promise<StatusResponse> {
    const status = (await this.client.request("GET", `/v1/sessions/${this.id}`)) as unknown as StatusResponse;
    return endIfOver(status, this.errors);
  }

  wait(): Promise<SessionResult> {
    return this.completion;
  }
}

/**
 * Settles a buffered response that breaks before its body ends. Without this a
 * connection lost after the headers leaves the caller waiting forever.
 */
function failOnBrokenResponse(res: http.IncomingMessage, reject: (err: TetherError) => void): void {
  res.on("error", (err) => reject(new TetherError("internal", false, err.message, undefined, err)));
  res.on("close", () => {
    if (!res.complete) {
      // The cause marks this as a transport failure: the service never answered.
      const cause = new Error("response ended before its body was complete");
      reject(new TetherError("internal", false, cause.message, undefined, cause));
    }
  });
}

/** What a run does with each service event; everything else is shared. */
interface RunHandlers<R> {
  resultField: "attempt_result" | "session_result";
  parseResult: (raw: Record<string, unknown> | undefined, truncated: boolean) => R;
  model: (ev: Record<string, unknown>) => Promise<Record<string, unknown>>;
  tool?: (call: Call) => Promise<ToolResult> | ToolResult;
  onIdle?: (ev: IdleEvent) => void | Promise<void>;
}

// The service owns the run defaults (gVisor, and its heartbeat, lease, grace
// and timeout), so only the options the caller set are sent.
function runOptions(opts: {
  runtime?: string;
  timeoutMs?: number;
  heartbeatMs?: number;
  leaseMs?: number;
  graceMs?: number;
}): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (opts.runtime) out.runtime = opts.runtime;
  setMillis(out, "timeout_ms", opts.timeoutMs);
  setMillis(out, "heartbeat_ms", opts.heartbeatMs);
  setMillis(out, "lease_ms", opts.leaseMs);
  setMillis(out, "grace_ms", opts.graceMs);
  return out;
}

// setMillis adds a millisecond option the caller set, as given. The service
// owns the rule for what a valid duration is and refuses the rest; a number
// JSON cannot carry is refused by encodeBody.
function setMillis(out: Record<string, unknown>, field: string, value: number | undefined): void {
  if (value !== undefined) out[field] = value;
}

// encodeBody is JSON.stringify for everything sent to the service, except
// that a number JSON cannot carry (NaN or an infinity) is an error here: JSON
// would write null for it, which changes what the caller said. This is the
// client's only check on a request; every other rule is the service's.
function encodeBody(value: unknown): Buffer {
  const text = JSON.stringify(value, (key, v) => {
    if (typeof v === "number" && !Number.isFinite(v)) {
      throw new TetherError("config", true, `${key || "value"} must be a finite number`);
    }
    return v;
  });
  return Buffer.from(text, "utf8");
}

// plainCopy reads value once and returns it as plain JSON data, with no
// getters, toJSON hooks or proxies left to behave differently on a later read.
function plainCopy(value: unknown): unknown {
  return JSON.parse(encodeBody(value).toString("utf8"));
}

// ServiceRefusal is the error for a request the service answered with a
// failure status. Every other request failure (a body that cannot be encoded,
// a broken connection) happened on this side and the service saw no answer.
class ServiceRefusal extends TetherError {}

// Every request and every event stream opens its own connection (agent:
// false), as the Python client does. Nothing waits in a shared pool behind a
// long-lived stream, and the host's global agent settings do not apply.
export class AgentTetherClient {
  readonly socketPath: string;
  /** How long a request may go unanswered before it fails. The event stream has no limit. */
  readonly timeoutMs: number;

  constructor(socketPath: string, timeoutMs = 30_000) {
    // A timer takes whole milliseconds up to 2^31-1; Node turns anything
    // else into 1 ms, which would fail every request.
    if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 2_147_483_647) {
      throw new TetherError("config", true, "timeoutMs must be a whole number from 1 to 2147483647");
    }
    this.socketPath = socketPath;
    this.timeoutMs = timeoutMs;
  }

  request(method: string, path: string, body?: unknown): Promise<Record<string, unknown>> {
    return new Promise((resolve, reject) => {
      const rawBody = body !== undefined ? encodeBody(body) : undefined;
      const headers: Record<string, string | number> = {};
      if (rawBody !== undefined) {
        headers["Content-Type"] = "application/json";
        headers["Content-Length"] = rawBody.length;
      }
      const req = http.request({ agent: false, socketPath: this.socketPath, method, path, headers }, (res) => {
        const chunks: Buffer[] = [];
        failOnBrokenResponse(res, reject);
        res.on("data", (chunk: Buffer) => chunks.push(chunk));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8").trim();
          let parsed: Record<string, unknown> = {};
          if (text) {
            try {
              parsed = JSON.parse(text) as Record<string, unknown>;
            } catch {
              parsed = {};
            }
          }
          const status = res.statusCode ?? 500;
          if (status >= 200 && status < 300) {
            resolve(parsed);
            return;
          }
          const wb = parsed as WireErrorBody;
          reject(
            new ServiceRefusal(
              wb.error?.code ?? "internal",
              Boolean(wb.error?.not_sent),
              wb.message ?? `HTTP ${status}`
            )
          );
        });
      });
      req.on("error", (err) => reject(new TetherError("internal", false, err.message, undefined, err)));
      // A service that accepts the request and never finishes answering must
      // not hold the caller: wait() settles only after its cleanup requests
      // do. The limit is on the whole request, so a response that trickles in
      // cannot extend it.
      const deadline = setTimeout(() => {
        const late = new Error(`no complete answer within ${this.timeoutMs} ms`);
        reject(new TetherError("internal", false, late.message, undefined, late));
        req.destroy(late);
      }, this.timeoutMs);
      req.on("close", () => clearTimeout(deadline));
      if (rawBody !== undefined) req.write(rawBody);
      req.end();
    });
  }

  private streamEvents(
    path: string,
    onEvent: (ev: Record<string, unknown>) => void
  ): { promise: Promise<void>; abort: () => void } {
    let activeReq: http.ClientRequest | undefined;
    let activeRes: http.IncomingMessage | undefined;
    let settled = false;
    let finishResolve = () => {};

    const promise = new Promise<void>((resolve, reject) => {
      finishResolve = () => {
        if (!settled) {
          settled = true;
          resolve();
        }
      };
      const finishReject = (err: unknown) => {
        if (!settled) {
          settled = true;
          reject(err);
        }
      };

      const req = http.request({ agent: false, socketPath: this.socketPath, method: "GET", path }, (res) => {
        activeRes = res;
        const status = res.statusCode ?? 500;
        if (status !== 200) {
          const chunks: Buffer[] = [];
          failOnBrokenResponse(res, finishReject);
          res.on("data", (chunk: Buffer) => chunks.push(chunk));
          res.on("end", () => {
            const text = Buffer.concat(chunks).toString("utf8").trim();
            let wb: WireErrorBody = {};
            try {
              if (text) wb = JSON.parse(text) as WireErrorBody;
            } catch {
              wb = {};
            }
            finishReject(
              new TetherError(
                wb.error?.code ?? "internal",
                Boolean(wb.error?.not_sent),
                wb.message ?? `HTTP ${status}`
              )
            );
          });
          return;
        }
        let buf = "";
        res.setEncoding("utf8");
        res.on("data", (chunk: string) => {
          buf += chunk;
          let idx = buf.indexOf("\n");
          while (idx !== -1) {
            const line = buf.slice(0, idx).trim();
            buf = buf.slice(idx + 1);
            if (line) {
              try {
                const ev = JSON.parse(line) as Record<string, unknown>;
                onEvent(ev);
              } catch (err) {
                req.destroy();
                finishReject(
                  new TetherError(
                    "internal",
                    false,
                    err instanceof Error ? err.message : String(err),
                    undefined,
                    err
                  )
                );
                return;
              }
            }
            idx = buf.indexOf("\n");
          }
        });
        res.on("end", () => {
          const rem = buf.trim();
          if (rem) {
            try {
              const ev = JSON.parse(rem) as Record<string, unknown>;
              onEvent(ev);
            } catch (err) {
              finishReject(
                new TetherError(
                  "internal",
                  false,
                  err instanceof Error ? err.message : String(err),
                  undefined,
                  err
                )
              );
              return;
            }
          }
          finishResolve();
        });
        res.on("close", () => finishResolve());
        res.on("error", (err) => finishReject(new TetherError("internal", false, err.message)));
      });
      activeReq = req;
      req.on("error", (err) => finishReject(new TetherError("internal", false, err.message)));
      req.end();
    });

    const abort = () => {
      activeRes?.destroy();
      activeReq?.destroy();
      finishResolve();
    };
    return { promise, abort };
  }

  /**
   * Forwards one run's service events to the host callbacks. The service owns
   * authorization: a handler runs only after the service grants its claim, and
   * the service decides the outcome of every submission, so this client keeps
   * no revocation or closing state.
   */
  private followRun<R>(
    prefix: string,
    id: string,
    h: RunHandlers<R>
  ): { completion: Promise<R>; errors: RunErrors } {
    let terminalResult: R | undefined;
    let terminalError: TetherError | undefined;
    let callbackError: unknown;
    // The failure that made this side revoke the run. It is the cause of the
    // run's end, ahead of an earlier handler error the run survived.
    // Flags, not the values, say whether a failure happened: a handler may
    // throw or reject with anything, undefined and null included.
    let runFailure: unknown;
    let runFailed = false;
    let callbackFailed = false;
    // Fixed once the run's outcome is known. A handler that fails after that
    // is kept on callbackError and changes nothing else.
    let ended: { cause: unknown; known: boolean } | undefined;
    const cause = (): unknown => (ended ? ended.cause : runFailed ? runFailure : callbackError);
    const end = (): void => {
      if (!ended) ended = { cause: cause(), known: runFailed || callbackFailed };
    };
    let abortStream = () => {};
    const recordCallbackError = (err: unknown): void => {
      if (callbackFailed) return;
      callbackFailed = true;
      callbackError = err;
    };

    // Host-side failure the service cannot see: keep the cause and revoke.
    // Once the run's outcome is known there is nothing left to fail: the
    // error is kept and the stream is left to deliver the outcome.
    const failRun = async (err: unknown): Promise<void> => {
      recordCallbackError(err);
      if (ended) return;
      if (!runFailed) {
        runFailed = true;
        runFailure = err;
      }
      try {
        await this.request("POST", `${prefix}/${id}/revoke`);
      } catch {
        if (!ended) abortStream();
      }
    };

    // Reports whether the service accepted the request. A service refusal
    // needs no client action: the service already closed or failed that
    // callback. Only a request the service never answered fails the run here.
    const post = async (path: string, body?: unknown): Promise<boolean> => {
      try {
        await this.request("POST", path, body);
        return true;
      } catch (err) {
        if (!(err instanceof ServiceRefusal)) {
          await failRun(err instanceof TetherError && err.cause !== undefined ? err.cause : err);
        }
        return false;
      }
    };

    const runCallback = async (
      cbId: string,
      defaultCode: ErrorCode,
      produce: () => Promise<Record<string, unknown>>
    ): Promise<void> => {
      const path = `${prefix}/${id}/callbacks/${cbId}`;
      if (!(await post(`${path}/claim`))) return;
      // The claim is granted: from here every path either submits an answer
      // or revokes the run, so the service never waits on this callback.
      try {
        // The handler's value is read once, here, into plain data, and that
        // copy is what is sent: a value that cannot be encoded is a handler
        // failure, and nothing can change between this check and the request.
        let answer: unknown = { error: { code: defaultCode } };
        try {
          answer = plainCopy(await produce());
        } catch (err) {
          recordCallbackError(err);
          try {
            if (err instanceof CallbackError) {
              answer = plainCopy({ error: err.toPayload(defaultCode) });
            }
          } catch {
            // An error that cannot be inspected or encoded still answers the claim.
          }
        }
        await post(path, answer);
      } catch (err) {
        await failRun(err);
      }
    };

    const stream = this.streamEvents(`${prefix}/${id}/events`, (ev) => {
      const typ = String(ev.type ?? "");
      if (typ === "model_callback") {
        void runCallback(String(ev.callback_id), "model_error", () => h.model(ev));
      } else if (typ === "tool_callback") {
        void runCallback(String(ev.callback_id), "tool_refused", async () => {
          if (!h.tool) {
            throw new CallbackError({
              code: "tool_refused",
              message: "no tool callback registered",
              notSent: true,
            });
          }
          return { tool_result: serializeToolResult(await h.tool(ev.call as Call)) };
        });
      } else if (typ === "idle") {
        const onIdle = h.onIdle;
        if (onIdle) void (async () => onIdle(ev.idle as IdleEvent))().catch(failRun);
      } else if (typ === "completed" || typ === "failed") {
        end();
        const res = h.parseResult(ev[h.resultField] as Record<string, unknown> | undefined, Boolean(ev.truncated));
        if (typ === "completed") {
          terminalResult = res;
        } else {
          const errObj = (ev.error as WireTerminalError) ?? {};
          terminalError = new TetherError(
            errObj.code ?? "internal",
            Boolean(errObj.not_sent),
            undefined,
            res,
            cause()
          );
        }
      }
    });
    abortStream = stream.abort;

    // The terminal event is the run's outcome. Once it has been read, a
    // stream that fails afterwards (the connection dropping before the
    // response body ends) does not replace it.
    const settle = (streamErr?: unknown): R => {
      end();
      if (terminalError) throw terminalError;
      if (terminalResult !== undefined) return terminalResult;
      if (streamErr !== undefined) {
        // A broken stream is reported with the run's cause, like every other
        // end: the failure that made this side abort it, or the handler
        // error kept before it broke.
        if (!ended?.known) throw streamErr;
        const code = streamErr instanceof TetherError ? streamErr.code : "internal";
        const detail = streamErr instanceof Error ? streamErr.message : "event stream failed";
        throw new TetherError(code, false, detail, undefined, cause());
      }
      if (terminalResult === undefined) {
        throw new TetherError("internal", false, "stream ended without terminal event", undefined, cause());
      }
      return terminalResult;
    };
    // A stream that ends before the terminal event leaves this side unable to
    // answer callbacks, so the run is revoked instead of being left to hold
    // its sandbox until a timeout.
    const revokeIfUnfinished = async (): Promise<void> => {
      if (terminalResult !== undefined || terminalError) return;
      try {
        await this.request("POST", `${prefix}/${id}/revoke`);
      } catch {
        // The run may already be gone, or the service unreachable.
      }
    };
    const completion = stream.promise.then(
      // The stream ending is an outcome too: the cause is fixed before the
      // cleanup below, which can take a while.
      async () => {
        end();
        await revokeIfUnfinished();
        return settle(undefined);
      },
      async (err) => {
        end();
        await revokeIfUnfinished();
        return settle(err);
      }
    );
    // Prevent unhandled rejection when callers inspect result later via wait().
    completion.catch(() => {});
    return { completion, errors: { callbackError: () => callbackError, cause, end } };
  }

  async health(): Promise<{ protocol: number; status: string }> {
    const data = await this.request("GET", "/v1/health");
    return { protocol: Number(data.protocol), status: String(data.status) };
  }

  async startAttempt(opts: AttemptOptions): Promise<AttemptHandle> {
    const reqBody: Record<string, unknown> = {
      profile: opts.profile,
      image: opts.image,
      ...runOptions(opts),
      ijson_tool_arguments: true,
      input: {
        instructions: opts.input.instructions,
        parts: opts.input.parts ?? [],
        seed: opts.input.seed,
        model: opts.input.model,
        max_tokens: opts.input.max_tokens,
        max_turns: opts.input.max_turns,
        tools: opts.input.tools ?? [],
      },
    };
    setMillis(reqBody, "lease_ceiling_ms", opts.leaseCeilingMs);
    if (opts.limits) reqBody.limits = opts.limits;

    const created = await this.request("POST", "/v1/attempts", reqBody);
    const id = String(created.id);

    const run = this.followRun<AttemptResult>("/v1/attempts", id, {
      resultField: "attempt_result",
      parseResult: parseAttemptResult,
      model: async (ev) => ({
        answer: serializeAnswer(await opts.model(ev.conversation as Record<string, unknown>)),
      }),
      tool: opts.tool,
    });
    return new AttemptHandle(this, id, run.completion, run.errors);
  }

  async runAttempt(opts: AttemptOptions): Promise<AttemptResult> {
    const handle = await this.startAttempt(opts);
    return handle.wait();
  }

  async startSession(opts: SessionOptions): Promise<SessionHandle> {
    const reqBody: Record<string, unknown> = {
      profile: opts.profile,
      image: opts.image,
      ...runOptions(opts),
      ijson_tool_arguments: true,
      input: opts.input,
    };
    setMillis(reqBody, "lease_ceiling_ms", opts.leaseCeilingMs);
    setMillis(reqBody, "max_pause_ms", opts.maxPauseMs);
    if (opts.limits) reqBody.limits = opts.limits;

    const created = await this.request("POST", "/v1/sessions", reqBody);
    const id = String(created.id);

    const run = this.followRun<SessionResult>("/v1/sessions", id, {
      resultField: "session_result",
      parseResult: parseSessionResult,
      model: async (ev) => serializeSessionResponse(await opts.model(ev.request as SessionModelRequest)),
      tool: opts.tool,
      onIdle: opts.onIdle,
    });
    return new SessionHandle(this, id, run.completion, run.errors);
  }
}
