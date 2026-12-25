import { count } from "../lib/format";

/** A count against a limit: a bar and the numbers in words. `max` is the limit,
 *  null for a manifest that sets none, and undefined when the kernel gives no
 *  limits to compare with. */
export function Meter({ label, value, max }: { label: string; value: number; max: number | null | undefined }) {
  if (max === undefined) return <span className="num">{count(value)}<span className="sub">{" (limit not available)"}</span></span>;
  if (max === null) return <span className="num">{count(value)}<span className="sub">{" (no daily limit set)"}</span></span>;
  return (
    <span className="meter-wrap">
      <meter className="meter" min={0} max={max} value={Math.min(value, max)} aria-label={`${label}, ${count(value)} of ${count(max)}`} />
      <span className="num">{`${count(value)} of ${count(max)}`}</span>
    </span>
  );
}
