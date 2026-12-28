import type { ReactNode } from "react";
import { CopyButton } from "./Hash";

/** `placeholder` is the word at the end of `text` that the person replaces; it is drawn marked and is not part of what a name or id in the command looks like. */
export type Command = { text: string; copy?: string; label?: string; note?: ReactNode; placeholder?: string; placeholders?: string[] };

/** The text with each word the person replaces drawn as a placeholder. */
function withPlaceholders(text: string, words: string[]): ReactNode {
  const escaped = words.map((w) => w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  const parts = text.split(new RegExp(`(${escaped.join("|")})`));
  return parts.map((part, i) => (words.includes(part) ? <var key={i} className="ph">{part}</var> : part));
}

/** Where a person must act: the exact commands, never a button that acts.
 *  Each hint follows the command at its index and the outro closes the block. */
export function CliBlock({ role, intro, commands, hints, outro, extra }: { role: ReactNode; intro: ReactNode; commands: Command[]; hints?: ReactNode[]; outro?: ReactNode; extra?: ReactNode }) {
  return (
    <div className="cli" role="group" aria-label="Sign at the CLI">
      <div className="cli-head">
        <span>Sign at the CLI</span>
        <span className="cli-role">{role}</span>
      </div>
      <div className="cli-body">
        <p>{intro}</p>
        {commands.map((c, i) => (
          <div key={i}>
            <div className="cmd">
              <pre role="group" aria-label={`Command ${i + 1}`} tabIndex={0}><code>{c.placeholders ? withPlaceholders(c.text, c.placeholders) : c.placeholder && c.text.endsWith(c.placeholder) ? <>{c.text.slice(0, -c.placeholder.length)}<var className="ph">{c.placeholder}</var></> : c.text}</code></pre>
              <CopyButton text={c.copy ?? c.text} label={c.label ?? `Copy command ${i + 1}`} />
            </div>
            {c.note ? <p className="hint">{c.note}</p> : null}
            {hints && hints[i] ? <p className="hint">{hints[i]}</p> : null}
          </div>
        ))}
        {extra}
        {outro ? <p className="hint">{outro}</p> : null}
      </div>
    </div>
  );
}
