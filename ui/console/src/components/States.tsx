import type { ReactNode } from "react";
import type { Failure } from "../lib/api";
import { utcTime, parse } from "../lib/format";

export function Loading() {
  return <div className="state sub">Reading from the kernel</div>;
}

export function NotAvailable({ note }: { note?: string }) {
  return (
    <span className="na">
      Not available{note ? <span className="sr-only">{`: ${note}`}</span> : null}
    </span>
  );
}

const REASONS: Record<string, string> = {
  rate: "Too soon. The kernel allows this once in a while; try again shortly.",
  role: "Your console role does not include this.",
  "posture stale": "Export needs a posture report younger than 10 minutes. Run posture first.",
  "not recorded": "The kernel could not write an audit entry this needs, so it refused. Nothing is shown until it can write again.",
  held: "The console is held: a revert is waiting for its audit entry. Every read is refused until the kernel writes it.",
  unreachable: "The console did not answer.",
  origin: "The request did not come from the console's own page.",
};

/** The sentence for a refusal. */
export function refusalText(failure: Failure, retryIn: number | null): string {
  if (failure.reason === "busy") {
    return `The kernel is busy (a page scan, a verification, or its first read of the log after the console came on).${retryIn !== null ? ` Trying again in ${retryIn} s.` : ""}`;
  }
  return REASONS[failure.reason] ?? `The kernel refused this read: ${failure.reason}.`;
}

/** What a panel shows when it has no data: loading, or why not. */
export function Unread({ loading, failure, retryIn }: { loading: boolean; failure: Failure | null; retryIn: number | null }) {
  if (loading) return <Loading />;
  if (!failure) return null;
  return (
    <div className="state" role="status">
      <p>{refusalText(failure, retryIn)}</p>
    </div>
  );
}

/** A strip for data that is on screen but older than it should be. */
export function StaleStrip({ at, failure }: { at: number | null; failure: Failure | null }) {
  if (!failure) return null;
  const d = at === null ? null : parse(new Date(at).toISOString());
  return (
    <div className="strip" role="status">
      {d ? `Not updated since ${utcTime(d)} UTC. ` : "Not updated. "}
      {`The last read was refused: ${failure.reason}.`}
    </div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="state">{children}</div>;
}
