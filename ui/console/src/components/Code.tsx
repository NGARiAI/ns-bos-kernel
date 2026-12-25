import { safe } from "../lib/format";

/** A kernel word in the code face: text, never markup, with the whole value in
 *  the title when a narrow screen shortens it. */
export function K({ children }: { children: string | number | null | undefined }) {
  const text = safe(children);
  return <code className="k" title={text}>{text}</code>;
}
