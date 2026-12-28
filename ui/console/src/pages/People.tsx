import { type ReactNode } from "react";
import { Button, Cell, Link, Column, Row, Table, TableBody, TableHeader } from "react-aria-components";
import { deviceNow, type Enrolment, type Operator, type People, type Rotation, type Sessions } from "../lib/api";
import { daysUntil } from "../lib/agents";
import { count as fmt, parse, plural, safe, utcClock, utcDate, utcTime } from "../lib/format";
import { useResource } from "../lib/resource";
import { useSession } from "../lib/session";
import { Badge, type Tone } from "../components/Badge";
import { K } from "../components/Code";
import { Hash } from "../components/Hash";
import { Icon } from "../components/Icon";
import { StaleStrip, Unread } from "../components/States";
import { TableFrame } from "../components/Table";
import { Time } from "../components/Time";

const na = <span className="na">Not available</span>;
const isErr = (v: unknown): v is { error: string } => typeof v === "object" && v !== null && !Array.isArray(v) && "error" in v;

const PROOF: Record<string, { tone: Tone; shape: string; label: string }> = {
  verifies: { tone: "pass", shape: "pass", label: "Verifies" },
  "does not verify": { tone: "fail", shape: "fail", label: "Does not verify" },
  "none, and one is required": { tone: "fail", shape: "fail", label: "None, and one is required" },
  none: { tone: "neutral", shape: "na", label: "None" },
  "not judged": { tone: "neutral", shape: "na", label: "Not judged" },
};

function Proof({ e, stale, at }: { e: Enrolment; stale: boolean; at: number | null }) {
  const known = PROOF[e.proof];
  if (!known) return <Badge tone="neutral" shape="na">{safe(e.proof)}</Badge>;
  if (known.label === "Verifies" && stale) return <Badge tone="neutral" shape="stale">{at ? `Verifies at ${utcClock(new Date(at))}` : "Verifies, stale"}</Badge>;
  return <Badge tone={known.tone} shape={known.shape}>{known.label}</Badge>;
}

function EnrolmentLine({ label, e, stale, at }: { label: string; e: Enrolment | undefined; stale: boolean; at: number | null }) {
  if (!e) return <span className="sub">{`${label}: no entry`}</span>;
  const when = parse(e.at);
  return (
    <span className="cell-stack">
      <span>{`${label} proof `}<Proof e={e} stale={stale} at={at} />{e.counts ? "" : <>{" "}<span className="sub">does not count</span></>}</span>
      <span className="sub num">
        {when ? `${utcDate(when)} ${utcTime(when)} UTC` : "Time not available"}
        {e.by ? <>{" by "}<K>{e.by}</K></> : null}
        {e.possession ? <>{", possession "}<K>{e.possession}</K></> : null}
        {e.factory_pin === true ? <>{", "}<Badge tone="caution" shape="unverified">Factory PIN</Badge></> : null}
      </span>
    </span>
  );
}

function Certificate({ o, now }: { o: Operator; now: number }) {
  if (!o.key_type && !o.subject && !o.not_after) return <span className="cell-stack"><span className="na">Not available</span><span className="sub">No pinned certificate</span></span>;
  const ends = parse(o.not_after);
  const left = daysUntil(o.not_after, now);
  return (
    <span className="cell-stack">
      {o.subject ? <span className="wrapcell"><bdi>{safe(o.subject)}</bdi></span> : null}
      <span className="num">{`${o.key_type ? safe(o.key_type) : "Key type not available"}${ends ? `, until ${utcDate(ends)}` : ""}`}</span>
      {left !== null && left < 30 ? <Badge tone="caution" shape="unverified">{left < 0 ? "Certificate expired" : "Ends within 30 days"}</Badge> : null}
    </span>
  );
}

function Words({ items, none }: { items: string[]; none: string }) {
  if (items.length === 0) return <span className="sub">{none}</span>;
  return <span className="list-k">{items.map((x) => (<K key={x}>{x}</K>))}</span>;
}

function rotationLines(r: Rotation | null): ReactNode {
  if (!r || isErr(r)) return na;
  const parts: ReactNode[] = [];
  if (r.automatic !== undefined) parts.push(r.automatic ? `Automatic rotation every ${r.days ?? "an unknown number of"} days` : "Automatic rotation is off");
  if (r.rotated !== undefined) parts.push(`${fmt(r.rotated)} rotated since start`);
  if (r.failed !== undefined) parts.push(`${fmt(r.failed)} failed since start`);
  if (r.records_to_move !== undefined) parts.push(`${fmt(r.records_to_move)} records to move`);
  return (
    <>
      <span className="num">{parts.map((p, i) => (<span key={i}>{i > 0 ? <span className="sep" aria-hidden="true">{" · "}</span> : null}{p}</span>))}</span>
      {r.waiting_for_recovery_bundle ? <>{" "}<Badge tone="caution" shape="unverified">Waiting for a recovery bundle</Badge></> : null}
      {r.last_failure !== undefined && r.last_failure !== null ? <p className="sub">{`Last failure: ${safe(Array.from(typeof r.last_failure === "string" ? r.last_failure : JSON.stringify(r.last_failure)).slice(0, 200).join(""))}`}</p> : null}
    </>
  );
}

export function PeoplePage() {
  const session = useSession();
  const res = useResource<People>("/api/people", 30);
  const open = useResource<Sessions>(session.isAdmin ? "/api/sessions" : null, 30);
  const data = res.data;
  const now = deviceNow();
  const asOf = res.at ? `${utcTime(new Date(res.at))} UTC` : null;
  const ops = data ? data.operators : [];
  const admins = ops.filter((o) => o.roles.includes("admin")).length;
  const retired = data && Array.isArray(data.retired) ? data.retired : null;
  const suspended = data && typeof data.agents_suspended === "number" ? data.agents_suspended : null;

  return (
    <>
      <div className="page-head">
        <div>
          <h1>People and keys</h1>
          <p className="meta">{asOf ? `As of ${asOf} by the device clock. Refreshes every 30 s.` : "Who can act, with which card and role, and how the keys are held."}</p>
        </div>
        <div className="head-act">
          <Button className="btn quiet" onPress={() => { void res.refresh(); void open.refresh(); }}><Icon name="refresh" />Refresh</Button>
        </div>
      </div>
      {!data ? (
        <section className="panel"><Unread loading={res.loading} failure={res.failure} retryIn={res.retryIn} /></section>
      ) : (
        <>
          <section className="panel" aria-labelledby="op-h">
            <div className="panel-head">
              <h2 id="op-h">Operators</h2>
              <span className="panel-meta">{`${plural(ops.length, "operator")}, ${admins} hold admin in roles.json · from `}<span className="mono">people</span></span>
            </div>
            <StaleStrip at={res.at} failure={res.failure} />
            {ops.length === 0 ? (
              <div className="state">
                <p>No operator is enrolled.</p>
                <p className="k2">An admin enrols a card at the CLI with <code className="k">ns-bos keys pin-operator</code>.</p>
              </div>
            ) : (
              <TableFrame label="Operators">
                <Table aria-label="Operators" className="tbl">
                  <TableHeader>
                    <Column isRowHeader id="operator">Operator</Column>
                    <Column id="roles">Roles</Column>
                    <Column id="console">Console role</Column>
                    <Column id="cert">Certificate</Column>
                    <Column id="fp">Fingerprint</Column>
                    <Column id="enrol">Enrolment</Column>
                    <Column id="seen">Last seen</Column>
                  </TableHeader>
                  <TableBody items={ops.map((o, i) => ({ o, id: `${i}-${o.user}` }))} dependencies={[res.stale, res.at]}>
                    {({ o, id }) => (
                      <Row id={id} textValue={safe(o.name)}>
                        <Cell>
                          <span className="cell-stack">
                            <span><bdi>{safe(o.name)}</bdi></span>
                            <K>{o.user}</K>
                            {o.person !== o.user ? <span className="sub">{"Person "}<K>{o.person}</K></span> : null}
                          </span>
                        </Cell>
                        <Cell><Words items={o.roles} none="None" /></Cell>
                        <Cell><Words items={o.console_roles} none="None" /></Cell>
                        <Cell><Certificate o={o} now={now} /></Cell>
                        <Cell><Hash value={o.fingerprint} what="SHA-256 of the certificate" /></Cell>
                        <Cell>
                          <span className="cell-stack">
                            <EnrolmentLine label="Pinned" e={o.enrolment.operator_pinned} stale={res.stale} at={res.at} />
                            <EnrolmentLine label="Card checked" e={o.enrolment.operator_card_checked} stale={res.stale} at={res.at} />
                          </span>
                        </Cell>
                        <Cell>{o.last_seen ? <Time iso={o.last_seen} date /> : <span className="sub">Not seen</span>}</Cell>
                      </Row>
                    )}
                  </TableBody>
                </Table>
              </TableFrame>
            )}
            <div className="panel-foot">Enrolment lines are read from the audit entries whose MAC checks. A proof is shown as the kernel judges it; a line the kernel does not read is shown as not judged.</div>
          </section>

          <section className="panel" aria-labelledby="key-h">
            <div className="panel-head">
              <h2 id="key-h">Keys</h2>
              <span className="panel-meta">from <span className="mono">people</span></span>
            </div>
            <StaleStrip at={res.at} failure={res.failure} />
            <dl className="ledger two">
              <dt>Key provider</dt>
              <dd className="v">{data.keys.provider ? <K>{data.keys.provider}</K> : na}</dd>
              <dt>Keystore serial</dt>
              <dd className="v num">{data.keys.keystore_serial !== null && data.keys.keystore_serial !== undefined ? safe(data.keys.keystore_serial) : na}</dd>
              <dt>Rotation</dt>
              <dd className="v">{rotationLines(data.keys.rotation)}</dd>
              <dt>Hold admin</dt>
              <dd className="v">
                <span className="num">{`${admins} of ${plural(ops.length, "enrolled operator")} hold admin in roles.json`}</span>
                <p className="sub">{"A name in roles.json with no enrolled identity is not counted here. The "}<Link href="/posture"><code className="k">console_admins</code>{" check on Posture"}</Link>{" is the one that counts admins with usable certificates."}</p>
              </dd>
              <dt>Agents suspended</dt>
              <dd className="v num">{suspended !== null ? fmt(suspended) : na}</dd>
              <dt>Retired ids</dt>
              <dd className="v">{retired ? <Words items={retired} none="None" /> : na}</dd>
            </dl>
          </section>

          {session.isAdmin ? (
            <section className="panel" aria-labelledby="ses-h">
              <div className="panel-head">
                <h2 id="ses-h">Open sessions</h2>
                <span className="panel-meta">admin only · from <span className="mono">sessions</span></span>
              </div>
              <StaleStrip at={open.at} failure={open.failure} />
              {open.data ? (
                open.data.sessions.length === 0 ? (
                  <div className="state">No session is open.</div>
                ) : (
                  <TableFrame label="Open sessions">
                    <Table aria-label="Open sessions" className="tbl">
                      <TableHeader>
                        <Column isRowHeader id="user">Operator</Column>
                        <Column id="source">Source</Column>
                        <Column id="opened">Opened</Column>
                        <Column id="last">Last call</Column>
                        <Column id="factor">Factor</Column>
                        <Column id="tag">Session</Column>
                      </TableHeader>
                      <TableBody items={open.data.sessions.map((s, i) => ({ s, id: `${i}-${s.session}` }))}>
                        {({ s, id }) => (
                          <Row id={id} textValue={safe(s.user)}>
                            <Cell><K>{s.user}</K></Cell>
                            <Cell><span className="mono">{safe(s.source)}</span></Cell>
                            <Cell><Time iso={s.opened_at} date /></Cell>
                            <Cell><Time iso={s.last_call} date /></Cell>
                            <Cell>{s.factor === "pin only" ? <Badge tone="fail" shape="fail">PIN only</Badge> : <span>{safe(s.factor)}</span>}</Cell>
                            <Cell><K>{s.session}</K></Cell>
                          </Row>
                        )}
                      </TableBody>
                    </Table>
                  </TableFrame>
                )
              ) : (
                <Unread loading={open.loading} failure={open.failure} retryIn={open.retryIn} />
              )}
            </section>
          ) : null}
        </>
      )}
    </>
  );
}
