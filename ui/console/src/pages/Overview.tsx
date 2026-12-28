import { useState, type ReactNode } from "react";
import { Button, Cell, Column, Link, Row, Table, TableBody, TableHeader } from "react-aria-components";
import { call, deviceNow, has, type AgentRequest, type Agents, type Approvals, type AuditPage, type Overview, type Posture, type Trip } from "../lib/api";
import { count as fmt, duration, groups, kernelTime, limitName, parse, plural, safe, tlsName, utcClock, utcDate, utcTime } from "../lib/format";
import { auditHref, isDigest } from "../lib/links";
import { useResource } from "../lib/resource";
import { useSession } from "../lib/session";
import { useVerify } from "../lib/verify";
import { Badge, PausedBadge, StatusBadge } from "../components/Badge";
import { CliBlock } from "../components/CliBlock";
import { K } from "../components/Code";
import { Hash } from "../components/Hash";
import { Icon } from "../components/Icon";
import { StaleStrip, Unread } from "../components/States";
import { TableFrame } from "../components/Table";
import { Time } from "../components/Time";
import { LIMIT_UNITS, MALFORMED_REQUEST, MALFORMED_TRIP, requestCommands, tripCommands } from "../lib/commands";
import { useOverview } from "../Shell";

type Tone = "fail" | "caution" | "neutral";
type Item = { key: string; tone: Tone; title: string; badges: ReactNode; facts: ReactNode; when?: string | null; evidence?: ReactNode; cli?: ReactNode; disclose?: { summary: ReactNode; body: ReactNode } };

const isList = <T,>(v: unknown): v is T[] => Array.isArray(v);
const num = (v: unknown): number | null => (typeof v === "number" ? v : null);
const isError = (v: unknown): boolean => typeof v === "object" && v !== null && "error" in v;

const sep = <span className="sep" aria-hidden="true">{" · "}</span>;

/** The audit entries that record a trip: the trip itself, the task's change of
 *  state when there is one, and the posture run. Each is a link only when the
 *  kernel's value for it has the shape the address needs. */
function TripEvidence({ trip, posture }: { trip: Trip; posture: Posture | null }) {
  const at = parse(trip.since);
  const win = at ? { since: new Date(at.getTime() - 30000), until: new Date(at.getTime() + 30000) } : null;
  const ask = (action: string) => (win ? `/api/audit?${new URLSearchParams({ cursor: "end", limit: "50", action, since: kernelTime(win.since), until: kernelTime(win.until) })}` : null);
  const tripped = useResource<AuditPage>(ask("runaway_tripped"), null);
  const moved = useResource<AuditPage>(trip.task ? ask("task_state_changed") : null, null);
  const entry = tripped.data?.entries.find((e) => isDigest(e.hash) && (e.details as { trip?: unknown } | undefined)?.trip === trip.trip);
  const task = trip.task ? moved.data?.entries.filter((e) => isDigest(e.hash) && e.resource === trip.task).at(-1) : undefined;
  const run = has(posture) ? parse(posture.generated_at) : null;
  if (!win && !run) return null;
  const near = win ? auditHref({ action: "runaway_tripped", ...win }) : null;
  const tripLink = win && entry ? auditHref({ action: "runaway_tripped", ...win, entry: entry.hash }) : null;
  const taskLink = win && task ? auditHref({ action: "task_state_changed", ...win, entry: task.hash }) : null;
  const short = (h: string | undefined) => `entry ${groups((h ?? "").slice(0, 8)).join(" ")}`;
  const parts: ReactNode[] = [];
  if (tripLink) parts.push(<span key="t"><Link href={tripLink}>{short(entry?.hash)}</Link>{" ("}<code className="k">runaway_tripped</code>{")"}</span>);
  else if (near && at) parts.push(<span key="n"><Link href={near}>{`audit entries near ${utcTime(at)} UTC`}</Link>{" ("}<code className="k">runaway_tripped</code>{")"}</span>);
  if (taskLink) parts.push(<span key="k"><Link href={taskLink}>{short(task?.hash)}</Link>{" ("}<code className="k">task_state_changed</code>{")"}</span>);
  if (run) parts.push(<span key="p"><Link href="/posture">{`posture run ${utcTime(run)} UTC`}</Link></span>);
  return (
    <p className="ev">
      {"Evidence: "}
      {parts.map((p, i) => (<span key={i}>{i > 0 ? ", " : ""}{p}</span>))}
    </p>
  );
}

function tripItem(trip: Trip, agents: Agents | null, posture: Posture | null): Item {
  const sponsor = agents?.agents.find((a) => a.name === trip.agent)?.sponsor ?? null;
  const reason = trip.reason ?? "";
  const known = trip.trip !== null;
  const built = tripCommands(trip);
  const extend = built?.extends ?? false;
  const commands = built ? [{ text: built.release, label: "Copy the resume command", placeholder: built.extends ? "N" : undefined }, { text: built.end, label: "Copy the end command" }] : [];
  return {
    key: `trip-${trip.agent}-${trip.trip}`,
    tone: "fail",
    title: `${safe(trip.agent)} is paused by a runaway trip`,
    when: trip.since,
    badges: <PausedBadge />,
    facts: (
      <>
        <p>
          {reason ? (
            <>
              {trip.limit ? <>{"Ceiling "}<K>{trip.limit}</K>{" reached: "}</> : <>{"Reason "}<K>{reason}</K>{": "}</>}
              {trip.count !== null ? `${fmt(trip.count)} of ${fmt(trip.value ?? 0)}${trip.limit && Object.hasOwn(LIMIT_UNITS, trip.limit) ? ` ${LIMIT_UNITS[trip.limit]}` : ""}` : "its limit"}
              {trip.task ? <>{" in task "}<K>{trip.task}</K></> : null}
              {". "}
            </>
          ) : "The kernel stopped this agent. "}
          {known ? <>{"Trip "}<K>{trip.trip}</K>{". "}</> : null}
          {sponsor ? <>{"Sponsor "}{safe(sponsor.name)}{" ("}<K>{sponsor.user}</K>{")."}</> : "It waits for its sponsor."}
        </p>
        <p className="with-badge">
          <StatusBadge status="fail" />
          {" Posture check "}<code className="k">runaway_trips</code>{" fails while the trip is open. It passes after the release and the next posture run."}
        </p>
      </>
    ),
    evidence: <TripEvidence trip={trip} posture={posture} />,
    cli: built ? (
      <CliBlock
        role={<>needs the <span className="mono">sponsor</span> role and your card</>}
        intro={extend ? "At the device, to resume the held task with a higher ceiling:" : "At the device, to resume the held task:"}
        commands={commands}
        hints={[
          extend ? <><var className="ph">N</var>{` is yours to choose, at most ${fmt(trip.value ?? 0)} (the ceiling's own value). To end the held task instead, any named operator:`}</> : "To end the held task instead, any named operator:",
        ]}
        outro={<>The CLI asks you to type the agent's name, then your PIN once, and records <code className="k">runaway_released</code>. The console cannot release a trip.</>}
      />
    ) : known ? (
      <p className="ev">{MALFORMED_TRIP}</p>
    ) : (
      <p className="ev">No trip id is recorded for this pause, so no command releases it from here.</p>
    ),
  };
}

function requestItem(r: AgentRequest, agents: Agents | null, user: string): Item {
  const built = requestCommands(r);
  const sponsored = agents?.agents.find((a) => a.name === r.agent)?.sponsor?.user === user;
  return {
    key: `req-${r.id}`,
    tone: "neutral",
    title: `${safe(r.agent)} asks for access`,
    when: r.requested_at,
    badges: <Badge tone="neutral" shape="waiting">Waiting</Badge>,
    facts: (
      <p>
        {"Request "}<K>{r.id}</K>{", list "}<K>{r.list}</K>{", target "}<K>{r.target}</K>{"."}
        {sponsored ? " You sponsor this agent." : ""}
      </p>
    ),
    cli: built ? undefined : <p className="ev">{MALFORMED_REQUEST}</p>,
    disclose: built
      ? {
          summary: <>{"Decide at the CLI: "}<span className="mono">ns-bos agents approve</span>{" or "}<span className="mono">deny</span></>,
          body: (
            <CliBlock
              role={<>needs the <span className="mono">sponsor</span> role and your card</>}
              intro="At the device, with your card:"
              commands={[{ text: built.approve, label: "Copy the approve command" }, { text: built.deny, label: "Copy the deny command" }]}
            />
          ),
        }
      : undefined,
  };
}

function Disclosure({ summary, body }: { summary: ReactNode; body: ReactNode }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button className="disclose" aria-expanded={open} onPress={() => setOpen((v) => !v)}>
        <span className={open ? "turn open" : "turn"}><Icon name="caret" /></span>
        <span>{summary}</span>
      </Button>
      {open ? body : null}
    </>
  );
}

function attention(o: Overview, a: Approvals | null, p: Posture | null, agents: Agents | null, user: string): Item[] {
  const items: Item[] = [];
  const trips = a && isList<Trip>(a.trips) ? a.trips : [];
  trips.forEach((t) => items.push(tripItem(t, agents, p)));
  if (o.audit.result === "failed") {
    items.push({ key: "audit", tone: "fail", title: "The audit log failed verification", badges: <Badge tone="fail" shape="fail">Failed</Badge>, facts: <p>{`Reason: ${safe(o.audit.reason ?? "not given")}.`}</p>, evidence: <p className="ev"><Link href="/audit">Open the audit log</Link></p> });
  }
  if (o.console.test_login) {
    const ends = parse(o.console.test_expires_at);
    const testEnds = ends ? `${utcDate(ends)} ${utcTime(ends)} UTC` : null;
    items.push({ key: "test", tone: "fail", title: "Test login is on", badges: <Badge tone="fail" shape="fail">On</Badge>, facts: <p>{`A PIN alone opens a read-only session${testEnds ? `, until ${testEnds}` : ""}. Posture fails while it is on.`}</p> });
  }
  const fips = o.fips as { required?: boolean; ok?: boolean } | null;
  if (fips && !isError(fips) && fips.required && !fips.ok) {
    items.push({ key: "fips", tone: "fail", title: "FIPS mode is required and the provider probe fails", badges: <Badge tone="fail" shape="fail">Fail</Badge>, facts: <p>The probe checks that the OpenSSL FIPS provider is loaded.</p> });
  }
  const confirm = o.pending_confirm;
  if (confirm) {
    items.push({
      key: "confirm", tone: "caution", title: "A change is pending confirm", when: confirm.until,
      badges: <Badge tone="caution" shape="unverified">Pending confirm</Badge>,
      facts: <p>{"Change "}<K>{confirm.change}</K>{" reverts at "}<Time iso={confirm.until} />{" unless confirmed with a card."}</p>,
    });
  }
  (a && isList<AgentRequest>(a.requests) ? a.requests : []).forEach((r) => items.push(requestItem(r, agents, user)));
  if (o.kernel.agent_enforcement === "monitor") {
    items.push({ key: "monitor", tone: "caution", title: "Agent enforcement is in monitor mode", badges: <Badge tone="caution" shape="unverified">Monitor</Badge>, facts: <p>Agents that fail their manifest still run.</p> });
  }
  const rotation = o.rotation as { waiting_for_recovery_bundle?: boolean } | null;
  if (rotation && !isError(rotation) && rotation.waiting_for_recovery_bundle) {
    items.push({ key: "bundle", tone: "caution", title: "Key rotation is waiting for a recovery bundle", badges: <Badge tone="caution" shape="unverified">Waiting</Badge>, facts: <p>The kernel does not rotate until a verified recovery bundle exists.</p> });
  }
  const hours = o.console.crl_hours_left;
  if (typeof hours === "number" && hours < 48) {
    items.push({ key: "crl", tone: "caution", title: "A revocation list is close to stale", badges: <Badge tone="caution" shape="unverified">{`${hours} h left`}</Badge>, facts: <p>An admin imports a fresh list at the CLI: <code className="k">ns-bos console crl import FILE</code></p> });
  }
  if (!o.air_gap) {
    items.push({ key: "air", tone: "caution", title: "Air-gap mode is off", badges: <Badge tone="caution" shape="unverified">Off</Badge>, facts: <p>Connections are allowed by the egress policy.</p> });
  }
  if (has(p)) {
    const covered = trips.length > 0 ? "runaway_trips" : "";
    const failed = p.checks.filter((c) => c.status === "fail" && c.name !== covered).map((c) => c.name);
    const unverified = p.checks.filter((c) => c.status === "unverified").map((c) => c.name);
    const at = parse(p.generated_at);
    if (failed.length > 0) {
      items.push({
        key: "posture",
        tone: "fail",
        title: `Posture: ${plural(failed.length, "check")} ${failed.length === 1 ? "fails" : "fail"}`,
        when: p.generated_at,
        badges: <StatusBadge status="fail" />,
        facts: (
          <p>
            {"Fail: "}<Names names={failed} />{". "}
            {unverified.length > 0 ? <>{"Unverified: "}<Names names={unverified} />{". "}</> : null}
            {at ? `Run ${utcTime(at)} UTC. ` : ""}Unverified is not a pass.
          </p>
        ),
        evidence: <p className="ev"><Link href="/posture">Open posture</Link></p>,
      });
    }
  }
  const order = { fail: 0, caution: 1, neutral: 2 };
  return items.sort((x, y) => order[x.tone] - order[y.tone]);
}

function Names({ names }: { names: string[] }) {
  return <>{names.map((n, i) => (<span key={n}>{i > 0 ? ", " : ""}<K>{n}</K></span>))}</>;
}

export function OverviewPage() {
  const session = useSession();
  const ov = useOverview();
  const approvals = useResource<Approvals>("/api/approvals", 15);
  const posture = useResource<Posture>("/api/posture", 15);
  const agents = useResource<Agents>("/api/agents", 30);
  const [running, setRunning] = useState(false);
  const [runNote, setRunNote] = useState<string | null>(null);
  const verify = useVerify(async () => { await ov.refresh(); });
  const o = ov.data;
  const asOf = ov.at ? `${utcTime(new Date(ov.at))} UTC` : null;

  async function runPosture() {
    setRunning(true);
    setRunNote(null);
    const out = await call("/api/posture/run", { method: "POST" });
    setRunning(false);
    if (!out.ok) setRunNote(out.reason === "rate" ? "Posture can run once a minute. Try again shortly." : `The kernel refused: ${out.reason}.`);
    await posture.refresh();
    await ov.refresh();
  }

  async function refreshAll() {
    await Promise.all([ov.refresh(), approvals.refresh(), posture.refresh(), agents.refresh()]);
  }

  const p = posture.data;
  const postureOld = has(p) ? p.stale : false;
  const items = o ? attention(o, approvals.data, p, agents.data, session.user) : [];
  const nothing = items.length === 0;

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Overview</h1>
          <p className="meta">{asOf ? `As of ${asOf} by the device clock. Refreshes every 15 s.` : "Reading from the kernel"}</p>
        </div>
        <div className="head-act">
          <Button className="btn quiet" onPress={() => { void refreshAll(); }}><Icon name="refresh" />Refresh</Button>
        </div>
      </div>
      <div className="cols">
        <div>
          <section className="panel" aria-labelledby="att-h">
            <div className="panel-head">
              <h2 id="att-h">Needs attention</h2>
              {o ? <span className="panel-meta">{plural(items.length, "item")}</span> : null}
            </div>
            {o ? (
              <>
                <StaleStrip at={ov.at} failure={ov.failure} />
                {nothing ? (
                  <div className="state">
                    <p>Nothing waits for a card.</p>
                    {has(p) ? (
                      <p className="sub">{`Posture: ${p.passed} pass, ${p.failed} fail, ${p.unverified} unverified, ${p.not_applicable} not applicable.`}</p>
                    ) : null}
                  </div>
                ) : (
                  <ul className="att">
                    {items.map((item) => (
                      <li key={item.key} className={`att-${item.tone}`}>
                        <article>
                          <div className="row1">
                            {item.badges}
                            <h3>{item.title}</h3>
                            {item.when ? <span className="when"><Time iso={item.when} now={deviceNow()} /></span> : null}
                          </div>
                          {item.facts}
                          {item.evidence}
                          {item.cli}
                          {item.disclose ? <Disclosure summary={item.disclose.summary} body={item.disclose.body} /> : null}
                        </article>
                      </li>
                    ))}
                  </ul>
                )}
              </>
            ) : (
              <Unread loading={ov.loading} failure={ov.failure} retryIn={ov.retryIn} />
            )}
          </section>

          <section className="panel" aria-labelledby="state-h">
            <div className="panel-head">
              <h2 id="state-h">State</h2>
              {session.operator && (!has(p) || postureOld) ? (
                <Button className="btn" isDisabled={running} onPress={runPosture}><Icon name="refresh" />Run posture</Button>
              ) : o && asOf ? (
                <span className="panel-meta">from <span className="mono">overview</span>{` at ${asOf}`}</span>
              ) : null}
              {runNote ? <span className="sub" role="status">{runNote}</span> : null}
            </div>
            {o ? <Ledger o={o} p={p} stale={ov.stale} postureStale={posture.stale} readAt={ov.at} verify={session.operator ? verify : null} /> : <Unread loading={ov.loading} failure={ov.failure} retryIn={ov.retryIn} />}
            {o ? <p className="panel-foot" id="fn-fips">FIPS mode: the probe checks that the OpenSSL FIPS provider is loaded. It is not a validation of the module or the device (<span className="mono">docs/FIPS.md</span>).</p> : null}
          </section>
        </div>

        <div>
          <section className="panel" aria-labelledby="sess-h">
            <div className="panel-head"><h2 id="sess-h">This session</h2></div>
            <dl className="ledger two">
              <dt>Operator</dt><dd className="v">{safe(session.name)}{" ("}<K>{session.user}</K>{")"}</dd>
              <dt>Console role</dt><dd className="v"><code className="k">{session.roles.find((r) => r.startsWith("console-")) ?? "none"}</code></dd>
              <dt>Factor</dt><dd className="v">{`${session.test ? "PIN only" : "Card"}, ${tlsName(session.tls_version)}`}</dd>
              {session.cert_sha256 ? (<><dt>{session.test ? "Connection certificate" : "Certificate"}</dt><dd className="v"><Hash plain value={session.cert_sha256} what="certificate SHA-256" /></dd></>) : null}
              {session.signed_in_at ? (<><dt>Signed in</dt><dd className="v"><Time iso={session.signed_in_at} /></dd></>) : null}
              <dt>Ends</dt><dd className="v"><Time iso={session.expires_at} />{limitName(session.lifetime_seconds) ? <span className="sub">{` (${limitName(session.lifetime_seconds)})`}</span> : null}</dd>
              <dt>Idle sign-out</dt><dd className="v num">{`after ${duration(session.idle_seconds)} without activity`}</dd>
            </dl>
          </section>
          <section className="panel" aria-labelledby="last-h">
            <div className="panel-head"><h2 id="last-h">Your last five sessions</h2></div>
            {o && o.recent_sessions ? (
              o.recent_sessions.length === 0 ? (
                <div className="state">No earlier session is recorded.</div>
              ) : (
                <TableFrame label="Your last five sessions">
                  <Table aria-label="Your last five sessions" className="tbl">
                    <TableHeader>
                      <Column isRowHeader id="time">Opened (UTC)</Column>
                      <Column id="source">Source</Column>
                      <Column id="factor">Factor</Column>
                    </TableHeader>
                    <TableBody items={o.recent_sessions.map((r, i) => ({ ...r, id: i }))}>
                      {(r) => (
                        <Row id={r.id}>
                          <Cell><span className="num">{(() => { const d = parse(r.timestamp); return d ? `${utcDate(d)} ${utcTime(d)}` : "Not available"; })()}</span></Cell>
                          <Cell><span className="mono">{safe(r.source)}</span></Cell>
                          <Cell>{safe(r.factor)}</Cell>
                        </Row>
                      )}
                    </TableBody>
                  </Table>
                </TableFrame>
              )
            ) : o ? (
              <div className="state"><span className="na">Not available</span><p className="k2">The kernel could not read this and says no more.</p></div>
            ) : (
              <Unread loading={ov.loading} failure={ov.failure} retryIn={ov.retryIn} />
            )}
            <div className="panel-foot">From your <code className="k">console_session_opened</code> entries whose MAC checks. A session you do not recognise is a reason to tell an admin.</div>
          </section>
        </div>
      </div>
    </>
  );
}

function Row3({ term, value, source }: { term: string; value: ReactNode; source?: ReactNode }) {
  return (
    <>
      <dt>{term}</dt>
      <dd className="v">{value}</dd>
      <dd className="src">{source ?? null}</dd>
    </>
  );
}

function Ledger({ o, p, stale, postureStale, readAt, verify }: { o: Overview; p: Posture | null; stale: boolean; postureStale: boolean; readAt: number | null; verify: ReturnType<typeof useVerify> | null }) {
  const now = deviceNow();
  const agents = (isError(o.agents) ? null : o.agents) as { runtime: Record<string, unknown> | null; sponsored: number | unknown[] | null; suspended: number | null } | null;
  const runtime = (agents?.runtime ?? null) as Record<string, unknown> | null;
  const registered = runtime ? num(runtime.agents) ?? num(runtime.registered) ?? (typeof runtime.agents === "object" && runtime.agents ? Object.keys(runtime.agents as object).length : null) : null;
  const sponsored = agents ? (isList(agents.sponsored) ? agents.sponsored.length : num(agents.sponsored)) : null;
  const suspended = agents ? num(agents.suspended) : null;
  const trips = num(o.open_trips);
  const fips = o.fips as { required?: boolean; ok?: boolean } | null;
  const rot = o.rotation as { automatic?: boolean; days?: number; failed?: number } | null;
  const na = <span className="na">Not available</span>;
  const aud = o.audit;
  const joined = (parts: (ReactNode | null)[]): ReactNode => {
    const shown = parts.filter((x) => x !== null);
    return shown.map((x, i) => (<span key={i}>{i > 0 ? sep : null}{x}</span>));
  };
  const failNames = has(p) ? p.checks.filter((c) => c.status === "fail").map((c) => c.name) : [];
  const unverifiedNames = has(p) ? p.checks.filter((c) => c.status === "unverified").map((c) => c.name) : [];
  const postureOld = has(p) && (p.stale || postureStale || stale);
  const allPass = has(p) && p.failed === 0 && p.unverified === 0;
  const link = (href: string, label: string) => <Link href={href}>{label}</Link>;
  const verifyAction = verify ? (
    <span className="vact">
      <Button className="btn" isDisabled={verify.running} onPress={() => { void verify.start(aud.job); }}>{verify.running ? `Verifying, ${verify.elapsed} s` : "Verify now"}</Button>
      {verify.note ? <span className="sub" role="status">{verify.note}</span> : null}
    </span>
  ) : null;
  return (
    <dl className="ledger">
      <Row3
        term="Kernel"
        value={joined([
          o.kernel.running
            ? <>{stale ? <Badge tone="neutral" shape="stale">{readAt ? `Running at ${utcClock(new Date(readAt))}` : "Running, stale"}</Badge> : <Badge tone="pass" shape="pass">Running</Badge>}{` up ${duration(o.kernel.uptime_seconds)}`}</>
            : <><StatusBadge status="fail" /> Not running</>,
          <>{"enforcement "}{o.kernel.agent_enforcement === "monitor" ? <Badge tone="caution" shape="unverified">Monitor</Badge> : <code className="k">enforce</code>}</>,
          `messages kept ${o.kernel.retention_days} days`,
        ])}
      />
      <Row3
        term="Agents"
        source={link("/agents", "Agents")}
        value={
          registered === null && sponsored === null && trips === null
            ? na
            : <span className="num">{joined([registered !== null ? `${registered} registered` : null, sponsored !== null ? `${sponsored} sponsored` : null, trips !== null ? `${trips} paused` : null, suspended !== null ? `${suspended} suspended` : null])}</span>
        }
      />
      <Row3
        term="Tasks"
        source={link("/approvals", "Approvals")}
        value={runtime && (num(runtime.pending_tasks) !== null || num(runtime.total_tasks) !== null) ? <span className="num">{joined([`${num(runtime.pending_tasks) ?? 0} pending`, `${num(runtime.held_tasks) ?? 0} held`, `${num(runtime.total_tasks) ?? 0} in all`])}</span> : na}
      />
      <Row3
        term="Audit log"
        source={link("/audit", "Audit log")}
        value={
          aud.result === "ok" ? (
            <>{stale ? <Badge tone="neutral" shape="stale">{`Verified at ${aud.time && parse(aud.time) ? utcClock(parse(aud.time) as Date) : "an unknown time"}`}</Badge> : <Badge tone="pass" shape="pass">Verified</Badge>}{" "}<span className="num">{fmt(aud.entries ?? 0)}</span>{" entries at "}<Time iso={aud.time} now={now} />{". Entries written since are not covered."}{verifyAction}</>
          ) : aud.result === "failed" ? (
            <><StatusBadge status="fail" /> {`Failed: ${safe(aud.reason ?? "no reason given")}`}{verifyAction}</>
          ) : (
            <><Badge tone="neutral" shape="not applicable">Not verified since the kernel started</Badge>{verifyAction}</>
          )
        }
      />
      <Row3
        term="Posture"
        source={link("/posture", "Posture")}
        value={
          !p ? na : !has(p) ? "No posture report since the kernel started." : (
            <>
              {postureOld ? (allPass ? <StatusBadge status="pass" stale at={utcClock(new Date(p.generated_at))} /> : <Badge tone="neutral" shape="stale">{`Run at ${utcClock(new Date(p.generated_at))}, not current`}</Badge>) : null}
              {p.failed > 0 ? <Badge tone="fail" shape="fail">{`${p.failed} fail`}</Badge> : null}{" "}
              {p.unverified > 0 ? <Badge tone="caution" shape="unverified">{`${p.unverified} unverified`}</Badge> : null}{" "}
              {allPass && !postureOld ? <Badge tone="pass" shape="pass">{`${p.passed} pass`}</Badge> : null}{" "}
              <span className="num">{allPass && !postureOld ? `${p.not_applicable} not applicable` : `${p.passed} pass${sepText}${p.not_applicable} not applicable`}</span>
              {", run "}<Time iso={p.generated_at} now={now} />
              {failNames.length + unverifiedNames.length > 0 ? (
                <><br /><span className="sub">
                  {failNames.length > 0 ? <>{"Fail: "}<Names names={failNames} />{". "}</> : null}
                  {unverifiedNames.length > 0 ? <>{"Unverified: "}<Names names={unverifiedNames} />{"."}</> : null}
                </span></>
              ) : null}
            </>
          )
        }
      />
      <Row3
        term="Keys"
        source={link("/people", "People and keys")}
        value={rot && !isError(rot) && rot.automatic !== undefined ? `Automatic rotation ${rot.automatic ? `every ${rot.days} days` : "is off"}, ${rot.failed ?? 0} failures since start` : na}
      />
      <Row3 term="Air gap" value={o.air_gap ? "On" : <Badge tone="caution" shape="unverified">Off</Badge>} />
      <Row3
        term="FIPS mode"
        source={<Link href="#fn-fips">What the probe shows</Link>}
        value={fips && !isError(fips) ? joined([fips.required ? "Required" : "Not required", `provider probe ${fips.ok ? "ok" : "not ok"}`]) : na}
      />
      <Row3
        term="Console"
        source={link("/settings", "Settings")}
        value={<span className="num">{joined([`${plural(o.console.sessions, "session")} open`, `test login ${o.console.test_login ? "on" : "off"}`, typeof o.console.crl_hours_left === "number" ? `soonest CRL ends in ${o.console.crl_hours_left} h` : null])}</span>}
      />
      <Row3
        term="Pending confirm"
        value={o.pending_confirm ? <>{"Change "}<K>{o.pending_confirm.change}</K>{" reverts at "}<Time iso={o.pending_confirm.until} /></> : "None"}
      />
    </dl>
  );
}

const sepText = " · ";
