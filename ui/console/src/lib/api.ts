// The console's own origin is the only server the page talks to. Every call
// returns an outcome object: a refusal is a value, not an exception.

export type Failure = { ok: false; status: number; error: string; reason: string };
export type Success<T> = { ok: true; status: number; result: T };
export type Outcome<T> = Success<T> | Failure;

// Reasons after which the console does not hold the session.
const ENDING = new Set([
  "no session", "session ended", "revoked", "revocation stale", "revocation missing",
  "chain", "certificate dates", "weak key", "not enrolled", "not named",
  "enrolment unchecked", "idle operator", "no console role", "test login off",
  "test login expired", "test login locked",
]);

let csrf = "";
let skewMs = 0;
let testMode = false;
const onActivity = new Set<() => void>();
const onEnded = new Set<(reason: string) => void>();
const onMode = new Set<(on: boolean) => void>();

export function setCsrf(token: string): void {
  csrf = token;
}

/** The device's clock in epoch milliseconds, from the Date header of the last reply. */
export function deviceNow(): number {
  return Date.now() + skewMs;
}

/** Device clock minus workstation clock, in milliseconds. */
export function clockSkew(): number {
  return skewMs;
}

export function subscribe(kind: "activity", fn: () => void): () => void;
export function subscribe(kind: "ended", fn: (reason: string) => void): () => void;
export function subscribe(kind: "mode", fn: (on: boolean) => void): () => void;
export function subscribe(kind: string, fn: (value: never) => void): () => void {
  const sets = { activity: onActivity, ended: onEnded, mode: onMode } as unknown as Record<string, Set<unknown>>;
  sets[kind].add(fn);
  return () => {
    sets[kind].delete(fn);
  };
}

export function isEnding(reason: string): boolean {
  return ENDING.has(reason);
}

export type CallOptions = { method?: "GET" | "POST"; body?: unknown; poll?: boolean };

// The kernel scans its audit log for one page at a time and refuses another as
// busy, so the page's own reads of it go one after the other.
let auditTail: Promise<unknown> = Promise.resolve();

export function call<T>(path: string, options: CallOptions = {}): Promise<Outcome<T>> {
  if ((options.method ?? "GET") === "GET" && /^\/api\/audit(\?|$)/.test(path)) {
    const next = auditTail.then(() => send<T>(path, options));
    auditTail = next.catch(() => undefined);
    return next;
  }
  return send<T>(path, options);
}

async function send<T>(path: string, options: CallOptions): Promise<Outcome<T>> {
  const method = options.method ?? "GET";
  const headers: Record<string, string> = {};
  if (method === "POST") {
    headers["content-type"] = "application/json";
    if (csrf) headers["x-csrf-token"] = csrf;
  }
  if (options.poll) headers["x-nsbos-poll"] = "1";
  let reply: Response;
  try {
    reply = await fetch(path, {
      method,
      headers,
      credentials: "same-origin",
      cache: "no-store",
      body: method === "POST" ? JSON.stringify(options.body ?? {}) : undefined,
    });
  } catch {
    return { ok: false, status: 0, error: "unreachable", reason: "unreachable" };
  }
  const date = Date.parse(reply.headers.get("date") ?? "");
  if (!Number.isNaN(date)) skewMs = date - Date.now();
  let body: Record<string, unknown> = {};
  try {
    body = (await reply.json()) as Record<string, unknown>;
  } catch {
    return { ok: false, status: reply.status, error: "failed", reason: "unreadable reply" };
  }
  if (typeof body.test_mode === "boolean" && body.test_mode !== testMode) {
    testMode = body.test_mode;
    onMode.forEach((fn) => fn(testMode));
  }
  if (body.ok === true) {
    if (!options.poll) onActivity.forEach((fn) => fn());
    return { ok: true, status: reply.status, result: body.result as T };
  }
  const reason = typeof body.reason === "string" ? body.reason : "";
  const error = typeof body.error === "string" ? body.error : "failed";
  if (ENDING.has(reason)) onEnded.forEach((fn) => fn(reason));
  return { ok: false, status: reply.status, error, reason: reason || error };
}

// -- shapes of the replies the three pages read ---------------------------------------------

export type Banner = { banner: string; banner_sha256: string; marking: string | null; test_login?: boolean; test_expires_at?: string | null };

export type SessionInfo = {
  user: string;
  name: string;
  person?: string;
  roles: string[];
  admin?: boolean;
  expires_at: string;
  idle_seconds: number;
  warning_seconds: number;
  test_mode?: boolean;
  test_expires_at?: string | null;
  /** What the console saw of the connection: the TLS version, the SHA-256 of
   *  the certificate it presented (null when the connection presented none),
   *  the time the session opened and the limit on its life in seconds. */
  tls_version?: string | null;
  cert_sha256?: string | null;
  signed_in_at?: string;
  lifetime_seconds?: number | null;
  csrf_token: string;
};

export type Maybe<T> = T | null;
export type Kernel = {
  running: boolean; uptime_seconds: number; agent_enforcement: string; retention_days: number;
  version: Maybe<string>; node: Maybe<string>; unread?: Record<string, string>;
};
export type PostureSummary =
  | { available: false }
  | { available?: undefined; generated_at: string; passed: number; failed: number; unverified: number; not_applicable: number; ok: boolean; age_seconds: number; stale: boolean };
export type AuditState = {
  result: "none" | "ok" | "failed"; reason?: Maybe<string>; time?: string; entries?: Maybe<number>;
  first_hash?: Maybe<string>; last_hash?: Maybe<string>; by?: string; job?: string;
};
export type Rotation = {
  automatic?: boolean; days?: number; rotated?: number; failed?: number; last_failure?: unknown;
  waiting_for_recovery_bundle?: boolean; records_to_move?: number;
} | { error: string };
export type Overview = {
  kernel: Kernel;
  agents: Maybe<{ runtime: Maybe<Record<string, unknown>>; sponsored: Maybe<number | unknown[]>; suspended: Maybe<number> }> | { error: string };
  open_trips: Maybe<number> | { error: string };
  pending_agent_requests: Maybe<number> | { error: string };
  pending_confirm: Maybe<{ change: string; until: string }>;
  posture: PostureSummary | { error: string };
  audit: AuditState;
  rotation: Rotation | null;
  air_gap: boolean;
  fips: Maybe<{ required: boolean; ok: boolean }> | { error: string };
  console: { sessions: number; test_login: boolean; test_expires_at: Maybe<string>; crl_hours_left: Maybe<number> | { error: string } };
  recent_sessions: Maybe<{ timestamp: string; source: string; factor: string }[]>;
};
export type Trip = {
  trip: Maybe<string>; agent: string; reason: Maybe<string>; since: Maybe<string>; limit: Maybe<string>;
  count: Maybe<number>; value: Maybe<number>; task: Maybe<string>;
  unread?: Record<string, string>;
};
export type AgentRequest = { id: string; agent: string; list: string; target: string; requested_at: string };
export type Signature = { role: string; user: string; signature_verifies: boolean; reason: Maybe<string> };
export type PendingChange = {
  id: string; change_sha256: Maybe<string>; class: Maybe<string>; summary: Maybe<string>; summary_ascii: Maybe<string>;
  derived: Maybe<{ dangerous: boolean; approvals: number; reduces_exposure: boolean }>; expires_at: Maybe<string>;
  signatures: Maybe<Signature[]>; unread?: Record<string, string>;
};
export type ChangeIds = { pending?: string[]; applied?: string[]; refused?: string[]; withdrawn?: string[] };
export type Approvals = {
  trips: Trip[] | { error: string } | null;
  requests: AgentRequest[] | { error: string } | null;
  changes?: ChangeIds | { error: string } | null;
  pending_omitted?: number | null;
  pending_changes?: PendingChange[] | { error: string } | null;
};
/** The limits a manifest sets for an agent: any of the twelve, and `models` for one model's own. */
export type Limits = Record<string, number | Record<string, Record<string, number>>>;
export type AgentItem = {
  name: string; registered?: boolean; manifest: string | null; detail?: Maybe<string>;
  paused: string | null | boolean; suspended: boolean | null;
  sponsor: Maybe<{ user: string; name: string; fingerprint?: Maybe<string> }>;
  manifest_sha256?: Maybe<string>; signed_at?: Maybe<string>; not_after?: Maybe<string>;
  agent_type?: Maybe<string>; tools?: Maybe<string[]>; models?: Maybe<string[]>; limits?: Maybe<Limits>;
  unread?: Record<string, string>;
  budget_used_today?: Maybe<{ day?: string; tokens?: number; requests?: number }>;
};
export type Agents = { readable?: boolean; agents: AgentItem[] };

export type Enrolment = { at: Maybe<string>; by: Maybe<string>; possession: Maybe<string>; factory_pin: Maybe<boolean>; counts: boolean; proof: string };
export type Operator = {
  user: string; name: string; person: string; fingerprint: string; subject: Maybe<string>; key_type: Maybe<string>;
  not_after: Maybe<string>; last_seen: Maybe<string>; roles: string[]; console_roles: string[];
  enrolment: { operator_pinned?: Enrolment; operator_card_checked?: Enrolment };
};
export type People = {
  operators: Operator[];
  retired: string[] | { error: string } | null;
  keys: { provider: Maybe<string>; keystore_serial: Maybe<number | string>; rotation: Rotation | null };
  agents_suspended: Maybe<number> | { error: string };
};
export type OpenSession = { user: string; source: string; opened_at: string; last_call: string; factor: string; session: string };
export type Sessions = { sessions: OpenSession[] };

export type PostureCheck = { name: string; status: "pass" | "fail" | "unverified" | "not applicable"; reason: string; environment: string | null };
export type Posture =
  | { available: false }
  | { available?: undefined; generated_at: string; environment: string; ok: boolean; passed: number; failed: number; unverified: number; not_applicable: number; checks: PostureCheck[]; age_seconds: number; stale: boolean };

export type AuditEntry = {
  offset: number; timestamp?: string; action?: string; actor?: string; resource?: string;
  details?: Record<string, unknown>; hash?: string; prev_hash?: string; key?: string;
  keyed?: boolean; verified?: boolean; keyless_unlisted?: boolean; withheld?: string;
};
export type AuditPage = { entries: AuditEntry[]; next_cursor: string | null; scanned?: number; size?: number };

/** True for a posture reply that holds a report (the kernel sends available: false only when none was run). */
export function has<T extends object>(p: T | null | undefined): p is Exclude<T, { available: false }> {
  return !!p && (p as { available?: boolean }).available !== false;
}

// -- models, the AI-BOM and the settings ------------------------------------------------------

export type ModelItem = {
  name: string; engine?: Maybe<string>; size_gb?: Maybe<number>; parameters?: Maybe<string>; context_length?: Maybe<number>;
  quantization?: Maybe<string>; status?: Maybe<string>; sha256?: Maybe<string>; file?: Maybe<string>; note?: Maybe<string>;
  matches_ollama_manifest?: Maybe<boolean>; provenance_checked?: boolean; signed?: Maybe<string>; signed_sha256?: Maybe<string>;
};
export type ModelManifest = {
  state?: Maybe<string>; reason?: Maybe<string>; signer?: Maybe<string>; signed_at?: Maybe<string>; required_by_environment?: Maybe<boolean>;
  directory?: Maybe<string>; entries?: { name: string; sha256?: Maybe<string>; size?: Maybe<number>; in_registry?: Maybe<boolean> }[];
};
export type ModelRegistry = { registry?: Maybe<string>; readable: boolean; error: Maybe<string>; items: ModelItem[]; manifest: ModelManifest };
export type GatewayLimits = { tokens_per_day?: Maybe<number>; requests_per_minute?: Maybe<number> };
export type GatewayAgent = { name: string; models_named?: Maybe<string[]>; models_signed?: Maybe<string[]>; model_limits?: Maybe<Record<string, GatewayLimits>> } & GatewayLimits;
export type GatewayInfo = {
  on: Maybe<boolean>; version?: Maybe<string>;
  engine?: { kind?: Maybe<string>; address?: Maybe<string>; problem?: Maybe<string> };
  engine_user_ids?: { set?: boolean; users?: Maybe<number[]>; problem?: Maybe<string> };
  signing?: Maybe<string>; meter?: { period?: Maybe<string>; rate_window_seconds?: Maybe<number> };
  agents: GatewayAgent[];
};
export type Budget = { day?: Maybe<string>; tokens?: Maybe<number>; requests?: Maybe<number> };
export type Models = { models: ModelRegistry; gateway: GatewayInfo; budgets: Record<string, Budget> | null };

export type BomAgent = {
  name: string; registered?: boolean; manifest?: Maybe<string>; detail?: Maybe<string>; manifest_version?: Maybe<number>;
  sponsor?: Maybe<{ user: string; name: string }>; tools?: Maybe<string[]>; paused?: Maybe<string | boolean>;
};
export type BomConsole = {
  readable: boolean; error?: Maybe<string>; on?: Maybe<boolean>; config_version?: Maybe<number>;
  bind?: Maybe<{ interface?: string; address?: string; port?: number }>;
  server_certificate_sha256_in_settings?: Maybe<string>;
  test_login?: Maybe<{ on?: boolean; user?: Maybe<string>; expires_at?: Maybe<string> }>;
  reported_by_the_console_process?: Record<string, unknown>;
  absent?: string[];
};
export type Aibom = {
  generated_at: string; complete: boolean; data_directory?: string;
  models: ModelRegistry;
  agents: { readable: boolean; error: Maybe<string>; items: BomAgent[] };
  tools: { name: string; agents: string[]; agents_whose_manifest_checks: string[] }[];
  gateway: GatewayInfo;
  console: BomConsole;
};

export type CaItem = { sha256: string; subject: string; not_after: Maybe<string>; trusted: boolean };
export type CrlItem = { issuer: string; number: Maybe<number>; this_update: Maybe<string>; next_update: Maybe<string>; fresh: boolean; revoked: Maybe<number> };
export type HistoryItem = { version: Maybe<number>; change: Maybe<string>; signers: Maybe<string>[]; applied_at: Maybe<string>; confirmed_at: Maybe<string> };
export type SettingsView = {
  version: Maybe<number>;
  settings: {
    enabled: boolean; bind: { interface?: string; address?: string; port?: number }; allow: string[];
    session: { idle_seconds: number; warning_seconds: number; lifetime_seconds: number; max_per_operator: number; max_total: number; tls12_for_rsa_cards: boolean };
    banner: string; marking: Maybe<string>; server_cert_sha256: Maybe<string>; crl_max_age_hours: number;
    roles: Record<string, string[]>; test_login: boolean;
  };
  cas: CaItem[]; crls: CrlItem[]; history: HistoryItem[];
};
