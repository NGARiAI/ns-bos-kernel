import { useCallback, useEffect, useRef, useState } from "react";
import { call, deviceNow, type Failure } from "./api";

export type Resource<T> = {
  data: T | null;
  failure: Failure | null;
  /** Device clock (epoch ms) of the last successful read. */
  at: number | null;
  loading: boolean;
  /** True when the last read failed or the data is older than twice its refresh interval. */
  stale: boolean;
  /** Seconds until the next try after a busy refusal, or null. */
  retryIn: number | null;
  refresh: () => Promise<void>;
};

const BACKOFF = [3, 6, 12, 30];

/** Reads one route, then again every `interval` seconds while the tab is
 *  visible. The first read counts as the operator's activity; later ones are
 *  polls and do not. A busy refusal is tried again after 3, 6, 12 and 30 s. */
export function useResource<T>(path: string | null, interval: number | null): Resource<T> {
  const [data, setData] = useState<T | null>(null);
  const [failure, setFailure] = useState<Failure | null>(null);
  const [at, setAt] = useState<number | null>(null);
  const [loading, setLoading] = useState(path !== null);
  const [retryIn, setRetryIn] = useState<number | null>(null);
  const tries = useRef(0);
  const timer = useRef<number | undefined>(undefined);
  const alive = useRef(true);
  const [clock, setClock] = useState(deviceNow);

  const run = useCallback(
    async (poll: boolean) => {
      if (path === null) return;
      const outcome = await call<T>(path, { poll });
      if (!alive.current) return;
      setLoading(false);
      if (outcome.ok) {
        tries.current = 0;
        setData(outcome.result);
        setFailure(null);
        setAt(deviceNow());
        setRetryIn(null);
      } else {
        setFailure(outcome);
        if (outcome.reason === "busy") {
          const wait = BACKOFF[Math.min(tries.current, BACKOFF.length - 1)];
          tries.current += 1;
          setRetryIn(wait);
        } else {
          setRetryIn(null);
        }
      }
    },
    [path],
  );

  useEffect(() => {
    alive.current = true;
    tries.current = 0;
    setData(null);
    setFailure(null);
    setAt(null);
    setLoading(path !== null);
    if (path !== null) void run(false);
    return () => {
      alive.current = false;
      window.clearTimeout(timer.current);
    };
  }, [path, run]);

  // A busy refusal counts down in text and then tries again.
  useEffect(() => {
    if (retryIn === null) return;
    if (retryIn <= 0) {
      void run(true);
      return;
    }
    const id = window.setTimeout(() => setRetryIn((n) => (n === null ? null : n - 1)), 1000);
    return () => window.clearTimeout(id);
  }, [retryIn, run]);

  useEffect(() => {
    if (path === null || interval === null) return;
    const id = window.setInterval(() => {
      if (!document.hidden) void run(true);
    }, interval * 1000);
    return () => window.clearInterval(id);
  }, [path, interval, run]);

  useEffect(() => {
    if (interval === null) return;
    const id = window.setInterval(() => setClock(deviceNow()), 5000);
    return () => window.clearInterval(id);
  }, [interval]);

  const refresh = useCallback(() => run(false), [run]);
  const old = at !== null && interval !== null && clock - at > 2 * interval * 1000;
  const stale = data !== null && (failure !== null || old);
  return { data, failure, at, loading, stale, retryIn, refresh };
}
