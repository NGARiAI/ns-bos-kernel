import { safe } from "../lib/format";
import { Badge, type Tone } from "./Badge";

type Word = { tone: Tone; shape: string; label: string };

/** The state of the owner's signed model manifest, by the kernel's word. */
export const MANIFEST: Record<string, Word> = {
  verified: { tone: "pass", shape: "pass", label: "Verified" },
  "not verified": { tone: "fail", shape: "fail", label: "Not verified" },
  "no key pinned": { tone: "neutral", shape: "na", label: "No key pinned" },
};

/** Whether a model is in the signed manifest, by the kernel's word. */
export const SIGNED: Record<string, Word> = {
  listed: { tone: "pass", shape: "pass", label: "Listed" },
  "not listed": { tone: "caution", shape: "unverified", label: "Not listed" },
  "manifest not usable": { tone: "neutral", shape: "na", label: "Manifest not usable" },
  "no manifest": { tone: "neutral", shape: "na", label: "No manifest" },
};

/** A kernel word drawn as a badge when it is one this page knows, as text otherwise. */
export function WordBadge({ table, value }: { table: Record<string, Word>; value: unknown }) {
  const known = typeof value === "string" && Object.hasOwn(table, value) ? table[value] : null;
  if (known) return <Badge tone={known.tone} shape={known.shape}>{known.label}</Badge>;
  return typeof value === "string" && value !== "" ? <Badge tone="neutral" shape="na">{safe(value)}</Badge> : <span className="na">Not available</span>;
}
