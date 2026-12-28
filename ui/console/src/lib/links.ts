// Addresses the pages build from what the kernel returned. A value is put into
// an address only when it matches the pattern the kernel itself uses for it,
// and then it is encoded; a value that does not match gives no address, and
// the caller shows plain text.

import { kernelTime, parse } from "./format";

/** A SHA-256 digest as the kernel writes it: 64 lowercase hex digits. */
export const SHA256 = /^[0-9a-f]{64}$/;
/** An audit action or actor word (the kernel's filter pattern). */
export const KERNEL_WORD = /^[A-Za-z0-9_.:@/-]{1,128}$/;

export const isDigest = (v: unknown): v is string => typeof v === "string" && SHA256.test(v);
export const isWord = (v: unknown): v is string => typeof v === "string" && KERNEL_WORD.test(v);

type Filters = { action?: string | null; actor?: string | null; since?: string | Date | null; until?: string | Date | null; entry?: string | null };

/** The address of the audit log with filters, or null when a given value is
 *  not one the kernel would take. Times are written as the kernel reads them. */
export function auditHref(f: Filters): string | null {
  const q = new URLSearchParams();
  for (const k of ["action", "actor"] as const) {
    const v = f[k];
    if (v === undefined || v === null) continue;
    if (!isWord(v)) return null;
    q.set(k, v);
  }
  for (const k of ["since", "until"] as const) {
    const v = f[k];
    if (v === undefined || v === null) continue;
    const d = v instanceof Date ? v : parse(v);
    if (!d || d.getUTCFullYear() < 1000) return null;
    q.set(k, kernelTime(d));
  }
  if (f.entry !== undefined && f.entry !== null) {
    if (!isDigest(f.entry)) return null;
    q.set("entry", f.entry);
  }
  return `/audit${q.size ? `?${q}` : ""}`;
}

/** The address of one agent's page, or null for a name the kernel does not use. */
export function agentHref(name: string): string | null {
  return /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(name) ? `/agents/${encodeURIComponent(name)}` : null;
}

/** An agent's name as the kernel's own check takes it. */
export const AGENT_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

/** The audit log filtered to the entries an agent's own activity writes, or
 *  null for a name the kernel does not use. */
export function agentAuditHref(name: string): string | null {
  return AGENT_NAME.test(name) ? auditHref({ actor: `agent:${name}` }) : null;
}

/** The address that opens one audit entry in the log: its action, a window of
 *  a minute around its time and its hash. Null unless all three have the shape
 *  the log's filters take. */
export function entryHref(entry: { action?: unknown; timestamp?: unknown; hash?: unknown }): string | null {
  if (!isWord(entry.action) || !isDigest(entry.hash) || typeof entry.timestamp !== "string") return null;
  const at = parse(entry.timestamp);
  if (!at) return null;
  return auditHref({ action: entry.action, since: new Date(at.getTime() - 30000), until: new Date(at.getTime() + 30000), entry: entry.hash });
}
