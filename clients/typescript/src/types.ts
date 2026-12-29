import type { CodedError } from "./errors.ts";

export interface Usage {
  input_tokens?: number;
  output_tokens?: number;
  cache_read_tokens?: number;
  cache_write_tokens?: number;
  thinking_tokens?: number;
  model?: string;
}

export interface UsageTotals {
  input_tokens?: number;
  output_tokens?: number;
  cache_read_tokens?: number;
  cache_write_tokens?: number;
  thinking_tokens?: number;
}

export interface CallUsage {
  request_id: number;
  usage: Usage;
}

export interface Definition {
  name: string;
  description: string;
  schema: Record<string, unknown>;
}

export interface Call {
  id: string;
  name: string;
  arguments: Record<string, unknown>;
}

export interface SeedToolCall {
  id: string;
  name: string;
  arguments: Record<string, unknown>;
}

export interface SeedToolResult {
  call_id: string;
  text?: string;
  content?: unknown;
  is_error?: boolean;
}

export interface SeedMessage {
  role: "user" | "assistant" | "tool";
  text?: string;
  parts?: string[];
  tool_calls?: SeedToolCall[];
  tool_results?: SeedToolResult[];
}

export interface Limits {
  max_frame?: number;
  max_concurrency?: number;
  /** Nanoseconds (a Go duration): one hour is 3_600_000_000_000. */
  max_lifetime?: number;
  max_model_calls?: number;
  max_output_tokens?: number;
  memory_bytes?: number;
  tmpfs_bytes?: number;
  max_pids?: number;
  cpus?: number;
}

export interface AttemptInput {
  instructions: string;
  parts?: string[];
  seed?: SeedMessage[];
  model: string;
  max_tokens: number;
  max_turns: number;
  tools?: Definition[];
}

export interface SessionInput {
  instructions: string;
  parts?: string[];
  seed?: SeedMessage[];
  model: string;
  allowed_models?: string[];
  max_tokens: number;
  tools?: Definition[];
  native_features?: boolean;
}

export interface Answer {
  text?: string;
  call?: Call;
  usage?: Usage;
}

export interface ToolResult {
  text?: string;
  stop?: boolean;
  /** The tool failed: the model receives text as a tool error, not a result. */
  isError?: boolean;
}

export interface Attribution {
  role: "unknown" | "main" | "subagent";
  agent_id?: string;
  positive: boolean;
}

export interface SessionModelRequest {
  request_id: number;
  route: string;
  query: string;
  is_token_count: boolean;
  model: string;
  max_tokens: number;
  body: unknown;
  attribution: Attribution;
  wrappers?: string[];
}

export interface SessionModelResponse {
  answer?: Answer;
  calls?: Call[];
  rawBody?: unknown;
  usage?: Usage;
}

export interface IdleEvent {
  last_message_id: number;
  status: "ready" | "completed" | "failed" | "interrupted";
}

export interface ExitEvidence {
  code?: number;
  signal?: number;
  sent: boolean;
  before?: number;
  after?: number;
}

export interface AttemptResult {
  text: string;
  stopped: boolean;
  calls: number;
  modelCalls: number;
  leaseRenewals: number;
  reason: string;
  evidence: ExitEvidence | null;
  late: number;
  egress: number;
  usage: UsageTotals;
  callUsage: CallUsage[];
  truncated: boolean;
}

export interface SessionResult {
  shutdownReason: string;
  calls: number;
  modelCalls: number;
  toolCalls: number;
  messagesSent: number;
  leaseRenewals: number;
  reason: string;
  evidence: ExitEvidence | null;
  late: number;
  egress: number;
  usage: UsageTotals;
  callUsage: CallUsage[];
  truncated: boolean;
}

export interface StatusResponse {
  id: string;
  status: "running" | "completed" | "failed";
  truncated?: boolean;
  attempt_result?: unknown;
  session_result?: unknown;
  error?: CodedError;
}

export type ShutdownReason =
  | "idle"
  | "completed"
  | "no_longer_needed"
  | "force_drain"
  | "capacity";
