// What an agent's manifest sets, in the order the kernel lists its limits.

import type { AgentItem, Limits } from "./api";
import { count } from "./format";

export type LimitRow = { key: string; label: string; counts: string };

/** The twelve limits a manifest may set and what each counts. */
export const LIMIT_ROWS: readonly LimitRow[] = [
  { key: "tokens_per_day", label: "Tokens per day", counts: "tokens through the gateway in one UTC day" },
  { key: "requests_per_minute", label: "Requests per minute", counts: "gateway requests in one minute" },
  { key: "max_tokens", label: "Tokens per request", counts: "tokens one request may ask for" },
  { key: "concurrent", label: "Concurrent requests", counts: "requests in progress at once" },
  { key: "task_steps", label: "Task steps", counts: "model requests in one task" },
  { key: "task_tool_calls", label: "Task tool calls", counts: "tools dispatched in one task" },
  { key: "task_tokens", label: "Task tokens", counts: "prompt and output tokens in one task" },
  { key: "task_seconds", label: "Task seconds", counts: "wall-clock seconds of one task" },
  { key: "tasks_per_day", label: "Tasks per day", counts: "tasks the agent creates in one UTC day" },
  { key: "repeat_calls", label: "Repeated calls", counts: "identical calls with identical results" },
  { key: "idle_calls", label: "Idle calls", counts: "calls in a row with no new result" },
  { key: "tool_errors", label: "Tool errors", counts: "failed or refused calls in a row" },
];

/** A limit the manifest sets for the agent, or null when it does not. */
export function limitValue(limits: Limits | null | undefined, key: string): number | null {
  const v = limits ? limits[key] : undefined;
  return typeof v === "number" ? v : null;
}

/** The limits each listed model has of its own: model name, limit key and value. */
export function modelLimits(limits: Limits | null | undefined): { model: string; key: string; value: number }[] {
  const per = limits ? limits.models : undefined;
  if (!per || typeof per !== "object") return [];
  const out: { model: string; key: string; value: number }[] = [];
  for (const [model, own] of Object.entries(per)) {
    if (!own || typeof own !== "object") continue;
    for (const [key, value] of Object.entries(own)) if (typeof value === "number") out.push({ model, key, value });
  }
  return out;
}

/** Whether the kernel gives this agent's limits: not for a manifest that does not
 *  check, nor when it names a reason it could not read them. */
export function limitsKnown(agent: Pick<AgentItem, "limits" | "unread">): boolean {
  return !!agent.limits && typeof agent.limits === "object" && !(agent.unread && "limits" in agent.unread);
}

/** The daily token limit to draw against: the number, null when the manifest sets
 *  none, undefined when the kernel gives no limits. */
export function tokenLimit(agent: Pick<AgentItem, "limits" | "unread">): number | null | undefined {
  return limitsKnown(agent) ? limitValue(agent.limits, "tokens_per_day") : undefined;
}

/** "400,000 tokens a day" and "60 requests a minute", from the two gateway limits a manifest may set. */
export function limitsLines(limits: Limits | null | undefined): string[] {
  const day = limitValue(limits, "tokens_per_day");
  const minute = limitValue(limits, "requests_per_minute");
  const parts: string[] = [];
  if (day !== null) parts.push(`${count(day)} tokens a day`);
  if (minute !== null) parts.push(`${count(minute)} requests a minute`);
  return parts;
}

/** The reason word the kernel gives for a manifest it does not check while the agent is held. */
export function heldWord(agent: Pick<AgentItem, "manifest" | "detail">): "paused" | "suspended" | null {
  return agent.manifest === "does not check" && (agent.detail === "paused" || agent.detail === "suspended") ? agent.detail : null;
}

/** Whether the kernel names this agent as paused, and the reason word it gives. */
export function pausedWord(agent: Pick<AgentItem, "paused">): string | null {
  return typeof agent.paused === "string" && agent.paused !== "" ? agent.paused : agent.paused === true ? "unknown" : null;
}

/** Days from `now` to an ISO time, or null for a time that does not read. */
export function daysUntil(iso: string | null | undefined, now: number): number | null {
  if (!iso) return null;
  const t = Date.parse(iso);
  return Number.isNaN(t) ? null : (t - now) / 86400000;
}
