import { ago, localLine, parse, utcDate, utcTime } from "../lib/format";

/** A time in UTC, with the age by the device clock when `now` is given. */
export function Time({ iso, now, date, bare }: { iso: string | null | undefined; now?: number; date?: boolean; bare?: boolean }) {
  const d = parse(iso);
  if (!d) return <span className="na">Not available</span>;
  const text = date ? `${utcDate(d)} ${utcTime(d)} UTC` : bare ? utcTime(d) : `${utcTime(d)} UTC`;
  return (
    <span className="num">
      <time dateTime={d.toISOString()}>{text}</time>
      {now !== undefined ? `, ${ago((now - d.getTime()) / 1000)}` : ""}
    </span>
  );
}

/** The three lines a detail view shows: UTC, local and the age. */
export function TimeLines({ iso, now }: { iso: string | null | undefined; now: number }) {
  const d = parse(iso);
  if (!d) return <span className="na">Not available</span>;
  return (
    <div className="times num">
      <time dateTime={d.toISOString()}>{`${utcDate(d)} ${utcTime(d)} UTC`}</time>
      <span>{localLine(d)}</span>
      <span>{`${ago((now - d.getTime()) / 1000)} by the device clock`}</span>
    </div>
  );
}
