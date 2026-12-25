import type { ReactNode } from "react";

/** A scroll container that holds a table: focusable and named, so a keyboard
 *  user can scroll it and a screen reader announces it. */
export function TableFrame({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="tablewrap" role="region" aria-label={label} tabIndex={0}>
      {children}
    </div>
  );
}
