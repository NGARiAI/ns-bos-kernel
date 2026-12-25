import { Icon, type IconName } from "./Icon";

export type Tone = "pass" | "fail" | "caution" | "neutral";

const SHAPE: Record<string, IconName> = { pass: "pass", fail: "fail", unverified: "unverified", "not applicable": "na", paused: "paused", stale: "stale", waiting: "clock" };

/** A status: the kernel's word, a shape and a colour together. */
export function Badge({ tone, shape, children, quiet }: { tone: Tone; shape: keyof typeof SHAPE | string; children: string; quiet?: boolean }) {
  return (
    <span className={`badge b-${tone}${quiet ? " b-quiet" : ""}`}>
      <Icon name={SHAPE[shape] ?? "unverified"} />
      {children}
    </span>
  );
}

export type CheckStatus = "pass" | "fail" | "unverified" | "not applicable";

export function StatusBadge({ status, stale, at }: { status: CheckStatus; stale?: boolean; at?: string }) {
  if (status === "pass" && stale) return <Badge tone="neutral" shape="stale">{at ? `Pass at ${at}` : "Pass, stale"}</Badge>;
  switch (status) {
    case "pass":
      return <Badge tone="pass" shape="pass">Pass</Badge>;
    case "fail":
      return <Badge tone="fail" shape="fail">Fail</Badge>;
    case "unverified":
      return <Badge tone="caution" shape="unverified">Unverified</Badge>;
    default:
      return <Badge tone="neutral" shape="not applicable">Not applicable</Badge>;
  }
}

/** A paused agent is red, the colour of the failing check that records it. */
export function PausedBadge() {
  return <Badge tone="fail" shape="paused">Paused</Badge>;
}
