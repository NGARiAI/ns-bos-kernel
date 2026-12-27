import { useState } from "react";
import { Button, Tooltip, TooltipTrigger } from "react-aria-components";
import { groups } from "../lib/format";
import { Icon } from "./Icon";

/** Copies text to the clipboard; returns false when the browser refuses. */
export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

export function CopyButton({ text, label }: { text: string; label: string }) {
  const [state, setState] = useState<"idle" | "done" | "failed">("idle");
  return (
    <TooltipTrigger delay={300}>
      <Button
        className="btn icon"
        aria-label={label}
        onPress={async () => setState((await copyText(text)) ? "done" : "failed")}
      >
        <Icon name="copy" />
      </Button>
      <Tooltip className="tooltip" offset={6}>{state === "done" ? "Copied" : state === "failed" ? "Select and copy by hand" : "Copy"}</Tooltip>
    </TooltipTrigger>
  );
}

/** The first and last 8 digits of a digest in groups of 4, with a copy button
 *  that takes the whole value. */
export function Hash({ value, what, plain }: { value: string | null | undefined; what: string; plain?: boolean }) {
  if (!value) return <span className="na">Not available</span>;
  const head = groups(value.slice(0, 8));
  const tail = groups(value.slice(-8));
  const spoken = `starting ${value.slice(0, 8)}, ending ${value.slice(-8)}`;
  return (
    <span className="hash-wrap">
      <span className="hash">
        <span className="sr-only">{spoken}</span>
        {head.map((g, i) => (<span key={"h" + i} aria-hidden="true">{g}</span>))}
        <span className="ell" aria-hidden="true">...</span>
        {tail.map((g, i) => (<span key={"t" + i} aria-hidden="true">{g}</span>))}
      </span>
      {plain ? null : <CopyButton text={value} label={`Copy full ${what}`} />}
    </span>
  );
}

/** The whole digest as 16 groups of 4 on two lines of 8, with a copy button. */
export function HashFull({ value, label, copy }: { value: string | null | undefined; label: string; copy: string }) {
  if (!value) return <span className="na">Not available</span>;
  return (
    <div>
      <div className="hlabel">
        <span>{label}</span>
        <CopyButton text={value} label={`Copy full ${copy}`} />
      </div>
      <div className="hashfull">
        <span className="sr-only">{value}</span>
        {groups(value).map((g, i) => (<span key={i} aria-hidden="true">{g}</span>))}
      </div>
    </div>
  );
}
