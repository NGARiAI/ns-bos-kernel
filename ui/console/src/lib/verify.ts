import { useEffect, useRef, useState } from "react";
import { call, type AuditState } from "./api";

/** Starts an audit verification and waits for its result, one second at a
 *  time, for up to ten minutes. `refresh` reads the state again when it ends. */
export function useVerify(refresh: () => Promise<void>) {
  const [elapsed, setElapsed] = useState<number | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const alive = useRef(true);
  const running = elapsed !== null;

  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);

  useEffect(() => {
    if (!running) return;
    const id = window.setInterval(() => setElapsed((n) => (n === null ? null : n + 1)), 1000);
    return () => window.clearInterval(id);
  }, [running]);

  async function start(before: string | undefined) {
    setNote(null);
    const out = await call<{ job: string }>("/api/audit/verify", { method: "POST" });
    if (!out.ok) {
      setNote(out.reason === "rate" ? "A verification may run once in 10 minutes. Try again later." : out.reason === "busy" ? "A verification or a page scan is already running." : `The kernel refused: ${out.reason}.`);
      return;
    }
    const job = out.result.job;
    setElapsed(0);
    for (let i = 0; i < 600; i++) {
      await new Promise((r) => window.setTimeout(r, 1000));
      if (!alive.current) return;
      const next = await call<AuditState>("/api/audit/state", { poll: true });
      if (next.ok && next.result.job === job && next.result.job !== before) break;
    }
    if (!alive.current) return;
    setElapsed(null);
    await refresh();
    if (alive.current) setNote("Verification finished.");
  }

  return { elapsed, running, note, start };
}
