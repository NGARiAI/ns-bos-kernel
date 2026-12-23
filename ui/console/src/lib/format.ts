// Text and time helpers. Every value a kernel string reaches the screen as is
// handled here first: it is text, never markup.

// Bidirectional and zero-width controls, C0 and C1 controls, line and
// paragraph separators, the soft hyphen, the Hangul fillers, the variation
// selectors, the interlinear annotation marks and the tag characters.
const HIDDEN = /[\u0000-\u001F\u007F-\u009F\u00AD\u115F\u1160\u180E\u061C\u200B-\u200F\u2028\u2029\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFE00-\uFE0F\uFEFF\uFFA0\uFFF9-\uFFFB\u3164\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/gu;

/** Kernel text with the characters that hide or reorder text shown as visible escapes. */
export function safe(value: unknown): string {
  if (value === null || value === undefined) return "";
  return String(value).replace(HIDDEN, (c) => {
    const code = c.codePointAt(0) as number;
    const hex = code.toString(16).toUpperCase();
    return code > 0xffff ? `\\u{${hex}}` : "\\u" + hex.padStart(4, "0");
  });
}

const two = (n: number) => String(n).padStart(2, "0");

export function parse(iso: string | null | undefined): Date | null {
  if (!iso) return null;
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? null : date;
}

export function utcTime(date: Date): string {
  return `${two(date.getUTCHours())}:${two(date.getUTCMinutes())}:${two(date.getUTCSeconds())}`;
}
export function utcClock(date: Date): string {
  return `${two(date.getUTCHours())}:${two(date.getUTCMinutes())}`;
}
export function utcDate(date: Date): string {
  return `${date.getUTCFullYear()}-${two(date.getUTCMonth() + 1)}-${two(date.getUTCDate())}`;
}
export function isoSecond(date: Date): string {
  return `${utcDate(date)}T${utcTime(date)}Z`;
}
/** A time as the kernel's audit filters take it: UTC with an explicit +00:00
 *  offset, which every supported Python reads (a trailing Z is read from 3.11). */
export function kernelTime(date: Date): string {
  return `${utcDate(date)}T${utcTime(date)}+00:00`;
}

/** "TLS 1.3" for the version string the console saw ("TLSv1.3"). */
export function tlsName(version: string | null | undefined): string {
  const m = /^TLSv(\d\.\d)$/.exec(version ?? "");
  return m ? `TLS ${m[1]}` : version ? safe(version) : "TLS version not recorded";
}

/** "8-hour limit" for a session lifetime in seconds, to the nearest minute. */
export function limitName(seconds: number | null | undefined): string | null {
  if (typeof seconds !== "number" || !Number.isFinite(seconds) || seconds < 60) return null;
  const s = Math.round(seconds / 60) * 60;
  return s % 3600 === 0 ? `${s / 3600}-hour limit` : `${duration(s)} limit`;
}

/** "09:19:07 your local time (UTC-05:00)". */
export function localLine(date: Date): string {
  const offset = -date.getTimezoneOffset();
  const sign = offset < 0 ? "-" : "+";
  const abs = Math.abs(offset);
  const zone = `UTC${sign}${two(Math.floor(abs / 60))}:${two(abs % 60)}`;
  const time = `${two(date.getHours())}:${two(date.getMinutes())}:${two(date.getSeconds())}`;
  return `${time} your local time (${zone})`;
}

/** Words for an age in seconds: "7 min ago", "3 h ago". */
export function ago(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  if (s < 90) return `${s} s ago`;
  if (s < 5400) return `${Math.round(s / 60)} min ago`;
  if (s < 172800) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} d ago`;
}

export function duration(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d} d ${h} h`;
  if (h > 0) return `${h} h ${m} min`;
  if (m > 0) return `${m} min`;
  return `${s} s`;
}

export function count(n: number): string {
  return n.toLocaleString("en-US");
}

/** A 64-digit hex value in groups of 4. */
export function groups(hex: string): string[] {
  return hex.match(/.{1,4}/g) ?? [hex];
}

export function plural(n: number, one: string, many = one + "s"): string {
  return `${count(n)} ${n === 1 ? one : many}`;
}
