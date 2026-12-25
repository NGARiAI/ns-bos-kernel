import { useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from "react";
import { Button, Cell, Column, ComboBox, Link, ListBox, ListBoxItem, Popover, Row, Table, TableBody, TableHeader, Input, Label, TextField, type Selection } from "react-aria-components";
import { deviceNow, type AuditEntry, type AuditPage, type AuditState } from "../lib/api";
import { PAGE, REACH, useForward } from "../lib/audit";
import { count as fmt, groups, kernelTime, parse, safe, utcDate, utcTime } from "../lib/format";
import { auditHref, isWord } from "../lib/links";
import { useResource } from "../lib/resource";
import { useRouter } from "../lib/router";
import { useSession } from "../lib/session";
import { useVerify } from "../lib/verify";
import { Badge } from "../components/Badge";
import { K } from "../components/Code";
import { copyText, Hash, HashFull } from "../components/Hash";
import { Icon } from "../components/Icon";
import { StaleStrip, Unread } from "../components/States";
import { TableFrame } from "../components/Table";
import { Time, TimeLines } from "../components/Time";

type Line =
  | { id: string; kind: "day"; day: string }
  | { id: string; kind: "line"; divider: ReactNode; good?: boolean }
  | { id: string; kind: "withheld"; text: string }
  | { id: string; kind: "entry"; entry: AuditEntry };

export function integrity(e: AuditEntry, quiet = true): ReactNode {
  if (e.keyed) {
    return e.verified ? <Badge quiet={quiet} tone="pass" shape="pass">MAC checks</Badge> : <Badge quiet={quiet} tone="fail" shape="fail">MAC does not check</Badge>;
  }
  return e.keyless_unlisted ? <Badge quiet={quiet} tone="fail" shape="fail">Keyless, not a CLI action</Badge> : <Badge quiet={quiet} tone="neutral" shape="not applicable">Keyless</Badge>;
}

function Value({ value, top }: { value: unknown; top?: boolean }): ReactNode {
  if (value === null || typeof value !== "object") return <span className="mono">{safe(value === null ? "null" : String(value))}</span>;
  if (Array.isArray(value)) {
    return (
      <ul className="nested">
        {value.map((v, i) => (<li key={i}><Value value={v} /></li>))}
      </ul>
    );
  }
  return (
    <dl className={top ? "kv" : "kv nested"}>
      {Object.entries(value as Record<string, unknown>).map(([k, v]) => (
        <div key={k} className="contents"><dt className="mono">{safe(k)}</dt><dd><Value value={v} /></dd></div>
      ))}
    </dl>
  );
}

function VerifyPanel() {
  const session = useSession();
  const state = useResource<AuditState>("/api/audit/state", 30);
  const { elapsed, running, note, start } = useVerify(state.refresh);
  const s = state.data;

  // The entry that records the run names the operator who started it, when
  // that entry's own MAC checks.
  const at = s && s.result !== "none" ? parse(s.time) : null;
  const lookup = at && s?.job ? new URLSearchParams({ cursor: "end", limit: "20", action: "console_audit_verified", since: kernelTime(new Date(at.getTime() - 5000)), until: kernelTime(new Date(at.getTime() + 60000)) }).toString() : null;
  const record = useResource<AuditPage>(lookup ? `/api/audit?${lookup}` : null, null);
  const operator = record.data?.entries.find((e) => e.keyed === true && e.verified === true && (e.details as { job?: unknown } | undefined)?.job === s?.job)?.actor ?? null;
  const jobLink = s?.by === "job" && s.job && at ? auditHref({ action: "console_audit_verified", since: at }) : null;

  return (
    <section className="panel verify" aria-labelledby="ver-h">
      <div className="panel-head">
        <h2 id="ver-h">Verification</h2>
        <span className="panel-meta">from <span className="mono">audit_state</span></span>
      </div>
      {s ? (
        <>
          <StaleStrip at={state.at} failure={state.failure} />
          <div className="verify-body">
            <dl className="facts">
              <div>
                <dt>Result</dt>
                <dd>
                  {s.result === "ok" ? (state.stale ? <Badge tone="neutral" shape="stale">Verified, stale</Badge> : <Badge tone="pass" shape="pass">Verified</Badge>) : s.result === "failed" ? <><Badge tone="fail" shape="fail">Failed</Badge>{` ${safe(s.reason ?? "")}`}</> : <Badge tone="neutral" shape="not applicable">Not verified since the kernel started</Badge>}
                </dd>
              </div>
              {s.result !== "none" ? (
                <>
                  <div><dt>Entries</dt><dd className="num big">{s.entries === null || s.entries === undefined ? "Not available" : fmt(s.entries)}</dd></div>
                  <div><dt>Range</dt><dd><Hash plain value={s.first_hash} what="first entry hash" /><span className="sub">to</span><Hash plain value={s.last_hash} what="last entry hash" /></dd></div>
                  <div><dt>Finished</dt><dd><Time iso={s.time} date={utcDate(at as Date) !== utcDate(new Date(deviceNow()))} now={deviceNow()} /></dd></div>
                  <div>
                    <dt>Run by</dt>
                    <dd>
                      {operator ? <K>{operator}</K> : null}
                      {jobLink && s.job ? (
                        <Link href={jobLink}>{`job ${groups(s.job.slice(0, 8)).join(" ")}`}</Link>
                      ) : operator ? null : "Not recorded"}
                    </dd>
                  </div>
                </>
              ) : null}
            </dl>
            <div className="verify-act">
              {session.operator ? (
                <>
                  <Button className="btn" isDisabled={running} onPress={() => { void start(s?.job); }}>{running ? `Verifying, ${elapsed} s` : "Verify now"}</Button>
                  <span className="sub">At most once in 10 min</span>
                </>
              ) : (
                <span className="sub">An operator can run a verification.</span>
              )}
            </div>
          </div>
          <div className="panel-foot">
            {note ? <p role="status">{note}</p> : null}
            Checks every hash, the chain and every MAC up to where it began. Entries written since are not covered until the next run. An anchor kept off the machine (<span className="mono">ns-bos audit anchor --sign</span>) is what shows nothing was cut from the end.
          </div>
        </>
      ) : (
        <Unread loading={state.loading} failure={state.failure} retryIn={state.retryIn} />
      )}
    </section>
  );
}

const ZONE_FORM = /^(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2}))?)?(?:Z|z|\+00:00)?$/;

/** A filter time as the kernel takes it (UTC with an offset), or null when it
 *  is not a time. A year below 1000 is refused: a two-digit year would be read
 *  as 19xx. */
function wellFormed(text: string): string | null {
  const m = ZONE_FORM.exec(text.trim());
  if (!m) return null;
  const [, y, mo, d, h = "00", mi = "00", sec = "00"] = m;
  if (+y < 1000) return null;
  const date = new Date(Date.UTC(+y, +mo - 1, +d, +h, +mi, +sec));
  if (Number.isNaN(date.getTime()) || date.getUTCMonth() !== +mo - 1 || date.getUTCDate() !== +d || +h > 23 || +mi > 59 || +sec > 59) return null;
  return kernelTime(date);
}

/** A time from the address as the form shows it: "YYYY-MM-DD hh:mm:ss". */
function shown(text: string | undefined): string {
  const d = parse(text);
  return d ? `${utcDate(d)} ${utcTime(d)}` : (text ?? "");
}

const TIME_FORM = "YYYY-MM-DD hh:mm:ss";
const MIB = 1024 * 1024;

export function AuditPage() {
  const router = useRouter();
  const [limit, setLimit] = useState(PAGE);
  const filters = useMemo(() => {
    const f: Record<string, string> = {};
    for (const k of ["action", "actor", "since", "until"]) {
      const v = router.search.get(k);
      if (v) f[k] = v;
    }
    return f;
  }, [router.search]);
  const wantedHash = router.search.get("entry");
  // A start time reads forward from the start of the log with the kernel's
  // cursor; without one the kernel gives the newest entries of its last 8 MiB.
  const forward = filters.since !== undefined;
  const tailQuery = new URLSearchParams({ ...filters, cursor: "end", limit: String(limit) }).toString();
  const tail = useResource<AuditPage>(forward ? null : `/api/audit?${tailQuery}`, null);
  const walk = useForward(forward ? JSON.stringify(filters) : null, filters);
  const page = forward ? walk : tail;
  const state = useResource<AuditState>("/api/audit/state", null);
  const [selected, setSelected] = useState<string | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const seen = useRef(new Set<string>());
  const heading = useRef<HTMLHeadingElement>(null);

  const entries = useMemo(() => (page.data ? [...page.data.entries].reverse() : []), [page.data]);
  entries.forEach((e) => { if (e.action && isWord(e.action)) seen.current.add(e.action); });
  const actions = [...new Set([...seen.current, ...(filters.action && isWord(filters.action) ? [filters.action] : [])])].sort();
  const lastHash = state.data?.last_hash ?? null;
  const onPage = lastHash !== null && entries.some((e) => e.hash === lastHash);
  const verifiedState = state.data && state.data.result === "ok" ? state.data : null;

  const lines: Line[] = useMemo(() => {
    const out: Line[] = [];
    let day = "";
    const verified = state.data && state.data.result === "ok";
    const oldest = entries.length ? parse(entries[entries.length - 1].timestamp) : null;
    const verifiedAt = state.data ? parse(state.data.time) : null;
    entries.forEach((e, i) => {
      if (e.withheld !== undefined) {
        out.push({ id: `w-${e.offset}`, kind: "withheld", text: `Withheld at offset ${fmt(e.offset)}: ${safe(e.withheld)}` });
        return;
      }
      const d = parse(e.timestamp);
      const dayText = d ? utcDate(d) : "";
      if (dayText && dayText !== day) {
        day = dayText;
        out.push({ id: `d-${dayText}-${i}`, kind: "day", day: dayText });
      }
      if (verified && e.hash === lastHash) {
        const first = state.data?.first_hash ? groups(state.data.first_hash.slice(0, 8)).join(" ") : null;
        const last = lastHash ? groups(lastHash.slice(0, 8)).join(" ") : "";
        out.push({
          id: `v-${e.offset}`,
          kind: "line",
          good: true,
          divider: <><strong>Verified to here.</strong>{` ${fmt(state.data?.entries ?? 0)} entries${first ? ` from ${first}` : ""} to ${last} at ${state.data?.time ? utcTime(new Date(state.data.time)) : ""} UTC. Rows above this line are not yet covered by a verification.`}</>,
        });
      }
      out.push({ id: `e-${e.offset}`, kind: "entry", entry: e });
    });
    if (verified && lastHash && !onPage && entries.length) {
      const edge = oldest && verifiedAt && oldest > verifiedAt ? "older" : "newer";
      const line: Line = { id: `edge-${edge}`, kind: "line", divider: <>{`The last verification ends in ${edge} entries than this page holds.`}</> };
      if (edge === "older") out.push(line);
      else out.unshift(line);
    }
    return out;
  }, [entries, state.data, lastHash, onPage]);

  // An entry named in the address is selected once its page is read.
  useEffect(() => {
    if (!wantedHash || !page.data) return;
    const found = entries.find((e) => e.hash === wantedHash || (e.hash && wantedHash.length >= 8 && e.hash.startsWith(wantedHash)));
    setSelected(found ? `e-${found.offset}` : null);
  }, [wantedHash, page.data, entries]);

  const current = lines.find((l) => l.id === selected && l.kind === "entry") as Extract<Line, { kind: "entry" }> | undefined;
  // Focus moves to the drawer's heading on every open, after the press that
  // opened it has handed focus back to the row.
  useEffect(() => {
    if (!current) return;
    const id = window.setTimeout(() => heading.current?.focus(), 0);
    return () => window.clearTimeout(id);
  }, [current?.id]); // eslint-disable-line react-hooks/exhaustive-deps

  const index = current ? entries.findIndex((e) => e.offset === current.entry.offset) : -1;
  const before = index >= 0 ? entries[index + 1] : undefined;

  function close() {
    const key = selected;
    setSelected(null);
    // An entry named in the address would be looked for again: drop it.
    if (wantedHash) {
      const next = new URLSearchParams(router.search);
      next.delete("entry");
      router.navigate(`${router.path}${next.size ? `?${next}` : ""}`, true);
    }
    window.setTimeout(() => {
      if (key) document.querySelector<HTMLElement>(`[data-key="${CSS.escape(key)}"]`)?.focus();
    }, 0);
  }

  function apply(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const next = new URLSearchParams();
    for (const k of ["action", "actor"]) {
      const v = String(data.get(k) ?? "").trim();
      if (!v) continue;
      if (!isWord(v)) {
        setFormError(`${k === "action" ? "Action" : "Actor"} is not a word the kernel takes: up to 128 letters, digits and _ . : @ / -.`);
        return;
      }
      next.set(k, v);
    }
    for (const k of ["since", "until"]) {
      const v = String(data.get(k) ?? "").trim();
      if (!v) continue;
      const iso = wellFormed(v);
      if (!iso) {
        setFormError(`${k === "since" ? "Since" : "Until"} is not a time. Use ${TIME_FORM}, in UTC, from the year 1000.`);
        return;
      }
      next.set(k, iso);
    }
    setFormError(null);
    setSelected(null);
    setLimit(PAGE);
    router.navigate(`/audit${next.size ? `?${next}` : ""}`);
  }

  function clear() {
    setFormError(null);
    setSelected(null);
    setLimit(PAGE);
    router.navigate("/audit");
  }

  const disabled = lines.filter((l) => l.kind !== "entry").map((l) => l.id);
  const folded = current !== undefined;
  const asOf = page.at ? `${utcTime(new Date(page.at))} UTC` : null;
  const next = page.data ? page.data.next_cursor : null;
  const wholeLog = page.data?.scanned !== undefined && page.data.size !== undefined && !forward && page.data.scanned >= page.data.size;
  const scannedMiB = page.data?.scanned !== undefined ? Math.max(1, Math.round(page.data.scanned / MIB)) : 0;

  const foot = forward ? (
    <>
      {next !== null && entries.length < REACH ? (
        <Button className="btn" isDisabled={walk.reading} onPress={() => { void walk.more(); }}>Load newer entries</Button>
      ) : null}
      <span className="sub">
        {next === null
          ? `${entries.length} entries from Since to the end of the log.`
          : entries.length >= REACH
            ? `The first ${REACH} entries from Since. More follow them; set Until to read another range.`
            : `${entries.length} entries from Since, read forward from the start of the log. Next cursor at offset ${fmt(Number(next))}.`}
      </span>
    </>
  ) : (
    <>
      {entries.length >= limit && limit < REACH ? (
        <Button className="btn" onPress={() => setLimit((n) => Math.min(REACH, n + PAGE))}>Load older entries</Button>
      ) : null}
      <span className="sub">
        {wholeLog
          ? `${entries.length} entries shown. The whole log was read.`
          : entries.length >= limit && limit >= REACH
            ? `Showing the newest ${REACH} entries of the last 8 MiB of the log. Set Since to read from the start of the log.`
            : `${entries.length} entries shown, newest first, from the last 8 MiB of the log. The kernel gives no cursor for this read, so older entries come from a larger page, up to ${REACH}, and then from Since, which reads forward from the start of the log.`}
      </span>
    </>
  );

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Audit log</h1>
          <p className="meta">{asOf ? <>{"The kernel's keyed, hash-chained record, read with "}<span className="mono">audit_page</span>{`. As of ${asOf}.`}</> : "Reading from the kernel"}</p>
        </div>
      </div>
      <VerifyPanel />
      <form className="filters" onSubmit={apply} onChange={() => setFormError(null)} aria-label="Filter the audit log">
        <ComboBox className="field" name="action" allowsCustomValue formValue="text" menuTrigger="focus" defaultInputValue={filters.action ?? ""} defaultItems={actions.map((a) => ({ id: a }))} key={`a-${router.search}`}>
          <Label>Action</Label>
          <div className="combo">
            <Input className="input mono" placeholder="Any action" />
            <Button className="btn icon quiet" aria-label="Show actions"><Icon name="chevron" /></Button>
          </div>
          <Popover className="popover combo-pop">
            <ListBox className="menu" renderEmptyState={() => <div className="menu-label">No action seen on this page matches. Type the action to filter by it.</div>}>
              {(item: { id: string }) => (
                <ListBoxItem id={item.id} textValue={item.id} className="menu-item mono">{safe(item.id)}</ListBoxItem>
              )}
            </ListBox>
          </Popover>
        </ComboBox>
        <TextField className="field" name="actor" defaultValue={filters.actor ?? ""} key={`b-${router.search}`}>
          <Label>Actor</Label>
          <Input className="input mono" />
        </TextField>
        <TextField className="field" name="since" defaultValue={shown(filters.since)} key={`c-${router.search}`} isInvalid={formError?.startsWith("Since") ?? false}>
          <Label>Since (UTC)</Label>
          <Input className="input mono" placeholder={TIME_FORM} />
        </TextField>
        <TextField className="field" name="until" defaultValue={shown(filters.until)} key={`d-${router.search}`} isInvalid={formError?.startsWith("Until") ?? false}>
          <Label>Until (UTC)</Label>
          <Input className="input mono" placeholder={TIME_FORM} />
        </TextField>
        <Button type="submit" className="btn">Apply</Button>
        <Button className="btn quiet" onPress={clear}>Clear</Button>
        <span className="sub push">Filters are exact.</span>
        {formError ? <p className="form-error" role="alert">{formError}</p> : null}
      </form>
      <section className="panel" aria-labelledby="ent-h">
        <div className="panel-head">
          <h2 id="ent-h">Entries</h2>
          <span className="panel-meta">
            {"newest first"}
            {folded ? " · the Hash column folds while an entry is open" : ""}
            {page.data ? (forward ? ` · from Since, ${entries.length} drawn here` : ` · page of ${limit}, ${entries.length} drawn here`) : ""}
            {" · "}
            <Button className="linkbtn" onPress={() => { void page.refresh(); }}>Check for newer</Button>
          </span>
        </div>
        {page.data ? (
          <>
            <StaleStrip at={page.at} failure={page.failure} />
            <p className="sr-only" id="aud-cap">Per-entry MAC checks. Chain verification is the panel above.</p>
            {wantedHash && !selected ? <p className="caption" role="status">Entry not found in that window.</p> : null}
            {lines.length === 0 ? (
              <div className="state">
                <p>
                  {forward
                    ? next === null
                      ? "No entry matches from Since to the end of the log. Filters are exact."
                      : `No match in the first ${scannedMiB} MiB of the log. Filters are exact.`
                    : wholeLog
                      ? "No entry matches. The whole log was read. Filters are exact."
                      : "No entry matches in the last 8 MiB of the log. Filters are exact. Set Since to read from the start of the log."}
                </p>
                {forward && next !== null ? <Button className="btn" isDisabled={walk.reading} onPress={() => { void walk.more(); }}>Scan further</Button> : null}
              </div>
            ) : (
              <div className={folded ? "split open" : "split"}>
                <div className="split-table">
                  <TableFrame label="Audit entries">
                    <Table
                      aria-label="Audit entries"
                      aria-describedby="aud-cap"
                      className="tbl audit"
                      selectionMode="single"
                      selectionBehavior="toggle"
                      selectedKeys={(selected ? new Set([selected]) : new Set()) as Selection}
                      disabledKeys={disabled}
                      onSelectionChange={(keys) => {
                        const key = keys === "all" ? null : ([...keys][0] as string | undefined) ?? null;
                        setSelected(key);
                      }}
                    >
                      <TableHeader>
                        <Column isRowHeader id="time">Time (UTC)</Column>
                        <Column id="action">Action</Column>
                        <Column id="actor">Actor</Column>
                        <Column id="resource">Resource</Column>
                        <Column id="integrity">Integrity</Column>
                        {folded ? null : <Column id="hash">Hash</Column>}
                      </TableHeader>
                      <TableBody items={lines} dependencies={[folded]}>
                        {(l) =>
                          l.kind === "entry" ? (
                            <Row id={l.id}>
                              <Cell><Time bare iso={l.entry.timestamp} /></Cell>
                              <Cell><span className="mono trunc" title={safe(l.entry.action)}>{safe(l.entry.action)}</span></Cell>
                              <Cell><span className="mono trunc" title={safe(l.entry.actor)}><bdi>{safe(l.entry.actor)}</bdi></span></Cell>
                              <Cell><span className="mono trunc" title={safe(l.entry.resource)}><bdi>{safe(l.entry.resource)}</bdi></span></Cell>
                              <Cell>{integrity(l.entry)}</Cell>
                              {folded ? null : <Cell><Hash value={l.entry.hash} what="entry hash" /></Cell>}
                            </Row>
                          ) : (
                            <Row id={l.id} className={l.kind === "line" ? (l.good ? "band good" : "band") : l.kind === "day" ? "dayrow" : "band"}>
                              <Cell colSpan={folded ? 5 : 6}>
                                {l.kind === "day" ? <span>{l.day}</span> : l.kind === "line" ? <><span className="bandline">{l.good ? <Icon name="pass" /> : null}<span>{l.divider}</span></span></> : l.text}
                              </Cell>
                            </Row>
                          )
                        }
                      </TableBody>
                    </Table>
                  </TableFrame>
                  <div className="table-foot">{foot}</div>
                </div>
                {current ? (
                  <aside className="drawer" aria-label={`Entry ${safe(current.entry.action)}`} onKeyDown={(e) => { if (e.key === "Escape") close(); }}>
                    <div className="drawer-head">
                      <div>
                        <p className="eyebrow">Entry</p>
                        <h2 ref={heading} tabIndex={-1} className="mono">{safe(current.entry.action)}</h2>
                      </div>
                      <Button className="btn icon" aria-label="Close entry" onPress={close}><Icon name="close" /></Button>
                    </div>
                    <div className="drawer-body">
                      <TimeLines iso={current.entry.timestamp} now={deviceNow()} />
                      <dl className="kv">
                        <dt>Actor</dt><dd className="mono"><bdi>{safe(current.entry.actor)}</bdi></dd>
                        <dt>Resource</dt><dd className="mono"><bdi>{safe(current.entry.resource)}</bdi></dd>
                      </dl>
                      <h3 className="dsec">Details</h3>
                      {current.entry.details && Object.keys(current.entry.details).length ? <Value top value={current.entry.details} /> : <span className="na">No details</span>}
                      <h3 className="dsec">Integrity</h3>
                      <dl className="kv">
                        <dt>MAC</dt><dd>{integrity(current.entry, false)}{current.entry.keyed ? <span className="sub">{" under the kernel's audit key"}</span> : null}</dd>
                        <dt>Key id</dt><dd><KeyId value={current.entry.key} /></dd>
                        <dt>Offset</dt><dd className="num">{`${fmt(current.entry.offset)} bytes`}</dd>
                      </dl>
                      <div className="hblock">
                        <HashFull value={current.entry.hash} label="Entry hash, SHA-256" copy="entry hash" />
                      </div>
                      <div className="hblock">
                        <HashFull value={current.entry.prev_hash} label="Previous hash" copy="previous hash" />
                        <p className="linked">
                          {before && before.hash === current.entry.prev_hash ? (
                            <>{"Equals the hash of the entry before it, "}<span className="mono">{safe(before.action)}</span>{" at "}<Time bare iso={before.timestamp} />{" UTC. The page compares the two values; it recomputes neither."}</>
                          ) : "The previous entry is not on this page."}
                        </p>
                      </div>
                      <p className="note">{"A per-entry MAC check is not a chain verification. "}{coverage(current.entry, entries, lastHash, verifiedState)}</p>
                      <p className="note">The copy below is the entry as this page read it: the kernel leaves out its MAC and withholds secret-looking details, so it is not the line as stored.</p>
                      <div className="drawer-actions">
                        <CopyEntry entry={current.entry} />
                        {isWord(current.entry.action) ? (
                          <Link className="btn quiet" href={auditHref({ action: current.entry.action }) ?? "/audit"}>{"Show only "}<span className="mono">{safe(current.entry.action)}</span></Link>
                        ) : null}
                      </div>
                    </div>
                  </aside>
                ) : null}
              </div>
            )}
          </>
        ) : (
          <Unread loading={page.loading} failure={page.failure} retryIn={page.retryIn} />
        )}
      </section>
    </>
  );
}

/** A key id as short hash groups when it is a digest, otherwise as it is. */
function KeyId({ value }: { value: string | undefined }) {
  if (!value) return <span className="na">Not recorded</span>;
  if (/^[0-9a-f]{16,}$/.test(value)) return <span className="hash" title={value}><span>{groups(value.slice(0, 8)).join(" ")}</span><span className="ell">...</span><span>{groups(value.slice(-8)).join(" ")}</span></span>;
  return <span className="mono">{safe(value)}</span>;
}

/** Where an entry stands against the last verification. */
function coverage(entry: AuditEntry, entries: AuditEntry[], lastHash: string | null, verified: AuditState | null): string {
  if (!verified) return "No verification has run since the kernel started.";
  const when = parse(verified.time);
  const at = when ? `${utcTime(when)} UTC` : "its time";
  const end = lastHash ? entries.find((e) => e.hash === lastHash) : undefined;
  if (end) return entry.offset > end.offset ? `This entry is newer than the last verification (${at}).` : `This entry lies inside the range of the last verification (${at}).`;
  const own = parse(entry.timestamp);
  if (own && when) return own > when ? `This entry is newer than the last verification (${at}).` : `This entry is dated before the last verification (${at}); this page does not hold the entry that ends it.`;
  return `The last verification was at ${at}.`;
}

function CopyEntry({ entry }: { entry: AuditEntry }) {
  const [state, setState] = useState<"idle" | "done" | "failed">("idle");
  const read = { timestamp: entry.timestamp, action: entry.action, actor: entry.actor, resource: entry.resource, details: entry.details, hash: entry.hash, prev_hash: entry.prev_hash, key: entry.key };
  return (
    <Button className="btn" onPress={async () => setState((await copyText(JSON.stringify(read, null, 2))) ? "done" : "failed")}>
      <Icon name="copy" />
      {state === "done" ? "Copied" : state === "failed" ? "Select and copy by hand" : "Copy entry as read (no MAC)"}
    </Button>
  );
}
