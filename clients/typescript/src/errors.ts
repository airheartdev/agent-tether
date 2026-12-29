export type ErrorCode =
  | "config"
  | "revoked"
  | "lease_expired"
  | "check_failed"
  | "tool_refused"
  | "model_error"
  | "oom"
  | "timeout"
  | "limit_exceeded"
  | "sandbox"
  | "session_closed"
  | "queue_full"
  | "internal";

export interface CodedError {
  code: ErrorCode;
  not_sent: boolean;
}

export class TetherError extends Error {
  readonly code: ErrorCode;
  readonly notSent: boolean;
  readonly detail: string;
  readonly result: unknown;

  constructor(code: ErrorCode, notSent = false, message?: string, result?: unknown, cause?: unknown) {
    const detail = message || code;
    super(
      `${code} (not_sent=${notSent}): ${detail}`,
      cause !== undefined ? { cause } : undefined
    );
    this.name = "TetherError";
    this.code = code;
    this.notSent = notSent;
    this.detail = detail;
    this.result = result;
  }
}

export interface CallbackErrorOptions {
  message?: string;
  code?: ErrorCode;
  interrupted?: boolean;
  notSent?: boolean;
  requestScoped?: boolean;
  status?: number;
  category?: string;
  publicMessage?: string;
}

export class CallbackError extends Error {
  readonly code?: ErrorCode;
  readonly interrupted: boolean;
  readonly notSent: boolean;
  readonly requestScoped: boolean;
  readonly status: number;
  readonly category: string;
  readonly publicMessage: string;

  constructor(opts: CallbackErrorOptions = {}) {
    super(opts.message || opts.code || "callback error");
    this.name = "CallbackError";
    this.code = opts.code;
    this.interrupted = Boolean(opts.interrupted);
    this.notSent = Boolean(opts.notSent);
    this.requestScoped = Boolean(opts.requestScoped);
    this.status = opts.status ?? 0;
    this.category = opts.category ?? "";
    this.publicMessage = opts.publicMessage ?? "";
  }

  /**
   * Serialize only sanitized C7 failure codes and structured flags.
   * Host-side exception messages stay local and are never sent to the service.
   */
  toPayload(defaultCode?: ErrorCode): Record<string, unknown> {
    const out: Record<string, unknown> = {};
    const code = this.code ?? (this.interrupted ? undefined : defaultCode);
    if (code) out.code = code;
    if (this.interrupted) out.interrupted = true;
    if (this.notSent) out.not_sent = true;
    if (this.requestScoped) out.request_scoped = true;
    if (this.status) out.status = this.status;
    if (this.category) out.category = this.category;
    if (this.publicMessage) out.public_message = this.publicMessage;
    return out;
  }
}
