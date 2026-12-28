import { useCallback, useEffect, useRef, useState } from "react";
import { call, deviceNow, type AuditEntry, type AuditPage, type Failure } from "./api";

/** Entries asked for in one call. */
export const PAGE = 50;
/** The most entries the page holds: the kernel's page limit. */
export const REACH = 200;
/** Calls one read makes before it stops and offers to go on: each scans at most 8 MiB. */
const CALLS = 16;

type State = { entries: AuditEntry[]; next: string | null; scanned: number; size: number | null; at: number | null; failure: Failure | null; loading: boolean; reading: boolean };
const EMPTY: State = { entries: [], next: null, scanned: 0, size: null, at: null, failure: null, loading: false, reading: false };

/** Reads the audit log forward from its start with the kernel's cursor, for a
 *  filter that names a start time: the kernel's read of the newest entries
 *  reaches back only 8 MiB. `key` is null when the page does not read this
 *  way. Entries are oldest first, at most REACH of them. */
export function useForward(key: string | null, params: Record<string, string>) {
  const [state, setState] = useState<State>(EMPTY);
  const ticket = useRef(0);
  const latest = useRef(state);
  latest.current = state;
  const wanted = useRef(params);
  wanted.current = params;

  const read = useCallback(async (from: string | null, keep: AuditEntry[], base: number) => {
    const mine = ++ticket.current;
    setState((s) => ({ ...s, reading: true, loading: keep.length === 0 && s.entries.length === 0 }));
    let entries = keep;
    let cursor = from;
    let scanned = base;
    let size: number | null = latest.current.size;
    let failure: Failure | null = null;
    let succeeded = false;
    const target = Math.min(REACH, keep.length + PAGE);
    for (let calls = 0; ; calls++) {
      const q = new URLSearchParams({ ...wanted.current, limit: String(Math.min(PAGE, REACH - entries.length)) });
      if (cursor !== null) q.set("cursor", cursor);
      const out = await call<AuditPage>(`/api/audit?${q}`, { poll: calls > 0 });
      if (mine !== ticket.current) return;
      if (!out.ok) {
        failure = out;
        break;
      }
      succeeded = true;
      entries = [...entries, ...out.result.entries];
      scanned += out.result.scanned ?? 0;
      size = out.result.size ?? size;
      cursor = out.result.next_cursor ?? null;
      if (cursor === null || entries.length >= target || calls + 1 >= CALLS) break;
    }
    setState((s) => ({ entries, next: cursor, scanned, size, at: succeeded ? deviceNow() : s.at, failure, loading: false, reading: false }));
  }, []);

  useEffect(() => {
    if (key === null) {
      ticket.current++;
      setState(EMPTY);
      return;
    }
    setState({ ...EMPTY, loading: true });
    void read(null, [], 0);
    return () => {
      ticket.current++;
    };
  }, [key, read]);

  const data: AuditPage | null = key !== null && (state.at !== null || state.entries.length > 0) ? { entries: state.entries, next_cursor: state.next, scanned: state.scanned, size: state.size ?? undefined } : null;
  return {
    data,
    failure: state.failure,
    at: state.at,
    loading: key !== null && state.loading,
    stale: data !== null && state.failure !== null,
    retryIn: null as number | null,
    reading: state.reading,
    refresh: useCallback(() => read(null, [], 0), [read]),
    more: useCallback(() => read(latest.current.next, latest.current.entries, latest.current.scanned), [read]),
  };
}
