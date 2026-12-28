import { useEffect, useState } from "react";
import { Button, Link } from "react-aria-components";
import { call, deviceNow, type AgentItem, type Approvals, type AuditEntry, type AuditPage, type Failure, type Trip } from "../lib/api";
import { LIMIT_ROWS, daysUntil, heldWord, limitValue, limitsKnown, modelLimits, pausedWord, tokenLimit } from "../lib/agents";
import { agentCommands, LIMIT_UNITS, MALFORMED_TRIP, tripCommands } from "../lib/commands";
import { count as fmt, parse, safe, utcDate, utcTime } from "../lib/format";
import { AGENT_NAME, agentAuditHref, entryHref } from "../lib/links";
import { useResource } from "../lib/resource";
import { Badge } from "../components/Badge";
import { CliBlock } from "../components/CliBlock";
import { K } from "../components/Code";
import { HashFull, Hash } from "../components/Hash";
import { Icon } from "../components/Icon";
import { Meter } from "../components/Meter";
import { StaleStrip, Unread } from "../components/States";
import { TableFrame } from "../components/Table";
import { Time } from "../components/Time";
import { integrity } from "./Audit";
import { ManifestBadge, StateBadges } from "./Agents";

const na = <span className="na">Not available</span>;
/** The kernel reads one page of the log at a time and refuses another as busy; a busy read is tried once more after its 3 s hint. */
const BUSY_WAIT_MS = 3000;
const ACTIONS = ["agent_sponsored", "agent_registered", "agent_suspended", "agent_resumed", "runaway_tripped", "runaway_released"];

/** Whether an audit entry is about this agent: by its resource, or by the name
 *  the entry's own details carry. */
function aboutAgent(e: AuditEntry, name: string): boolean {
  const d = (e.details ?? {}) as { name?: unknown; agent?: unknown };
  return e.resource === name || e.resource === `agent:${name}` || d.name === name || d.agent === name;
}

/** The newest entries of the actions that record an agent's sponsorship,
 *  registration, suspension and trips, one read after another. */
function useAgentEntries(name: string | null) {
  const [state, setState] = useState<{ entries: AuditEntry[] | null; failure: Failure | null; loading: boolean }>({ entries: null, failure: null, loading: name !== null });
  useEffect(() => {
    if (name === null) return;
    let live = true;
    setState({ entries: null, failure: null, loading: true });
    void (async () => {
      const found: AuditEntry[] = [];
      for (const action of ACTIONS) {
        const ask = () => call<AuditPage>(`/api/audit?${new URLSearchParams({ cursor: "end", limit: "200", action })}`, { poll: true });
        let out = await ask();
        if (!out.ok && out.reason === "busy" && live) {
          await new Promise((done) => window.setTimeout(done, BUSY_WAIT_MS));
          if (live) out = await ask();
        }
        if (!live) return;
        if (!out.ok) {
          setState({ entries: null, failure: out, loading: false });
          return;
        }
        found.push(...out.result.entries.filter((e) => aboutAgent(e, name)));
      }
      found.sort((a, b) => (parse(b.timestamp)?.getTime() ?? 0) - (parse(a.timestamp)?.getTime() ?? 0));
      setState({ entries: found.slice(0, 12), failure: null, loading: false });
    })();
    return () => { live = false; };
  }, [name]);
  return state;
}

function List({ items }: { items: string[] | null | undefined }) {
  if (!items) return na;
  if (items.length === 0) return <span className="sub">None listed</span>;
  return <span className="list-k">{items.map((x) => (<K key={x}>{x}</K>))}</span>;
}

function Facts({ agent, stale, at, now }: { agent: AgentItem; stale: boolean; at: number | null; now: number }) {
  const left = daysUntil(agent.not_after, now);
  const ends = parse(agent.not_after);
  const reason = agent.manifest === "does not check" && heldWord(agent) === null ? agent.detail ?? null : null;
  const facts = agent.manifest === "checks";
  return (
    <dl className="ledger two">
      <dt>Manifest</dt>
      <dd className="v"><ManifestBadge agent={agent} stale={stale} at={at} />{reason ? <>{" "}<K>{reason}</K></> : null}</dd>
      <dt>Registered</dt>
      <dd className="v">{agent.registered === true ? "Yes, in the agent registry" : agent.registered === false ? "No, it has no registry entry" : na}</dd>
      {facts ? (<>
      <dt>Type</dt>
      <dd className="v">{agent.agent_type ? <K>{agent.agent_type}</K> : na}</dd>
      <dt>Sponsor</dt>
      <dd className="v">{agent.sponsor ? <>{safe(agent.sponsor.name)}{" ("}<K>{agent.sponsor.user}</K>{")"}</> : na}</dd>
      <dt>Sponsor certificate</dt>
      <dd className="v"><Hash value={agent.sponsor?.fingerprint} what="SHA-256 of the sponsor's certificate" /></dd>
      <dt>Signed</dt>
      <dd className="v">{agent.signed_at ? <Time iso={agent.signed_at} date /> : na}</dd>
      <dt>Sponsorship ends</dt>
      <dd className="v">
        {ends ? <Time iso={agent.not_after} date /> : na}
        {left !== null && left <= 14 ? <>{" "}<Badge tone="caution" shape="unverified">{left < 0 ? "Sponsorship ended" : `Sponsorship ends ${utcDate(ends as Date)}`}</Badge></> : null}
      </dd>
      <dt>Tools</dt>
      <dd className="v"><List items={agent.tools} /></dd>
      <dt>Models</dt>
      <dd className="v"><List items={agent.models} /></dd>
      <dt>Manifest digest</dt>
      <dd className="v">{agent.manifest_sha256 ? <HashFull value={agent.manifest_sha256} label="SHA-256 of the manifest" copy="SHA-256 of the manifest" /> : na}</dd>
      </>) : null}
    </dl>
  );
}

function Limits({ agent }: { agent: AgentItem }) {
  const per = modelLimits(agent.limits);
  if (!limitsKnown(agent)) {
    return <div className="state"><span className="na">Not available</span><p className="k2">The kernel gives no limits for a manifest that does not check, and says no more.</p></div>;
  }
  return (
    <>
      <TableFrame label="Limits the manifest sets">
        <table className="data lim" aria-label="Limits the manifest sets">
          <thead>
            <tr><th scope="col">Limit</th><th scope="col">What it counts</th><th scope="col" className="c-num">Manifest sets</th></tr>
          </thead>
          <tbody>
            {LIMIT_ROWS.map((r) => {
              const v = limitValue(agent.limits, r.key);
              return (
                <tr key={r.key}>
                  <th scope="row"><span className="mono">{r.key}</span></th>
                  <td>{r.counts}</td>
                  <td className="c-num">{v !== null ? fmt(v) : <span className="sub">Not set, the kernel&apos;s default applies</span>}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </TableFrame>
      {per.length > 0 ? (
        <TableFrame label="Limits the manifest sets for one model">
          <table className="data lim" aria-label="Limits the manifest sets for one model">
            <thead>
              <tr><th scope="col">Model</th><th scope="col">Limit</th><th scope="col" className="c-num">Manifest sets</th></tr>
            </thead>
            <tbody>
              {per.map((r) => (
                <tr key={`${r.model}/${r.key}`}>
                  <th scope="row"><K>{r.model}</K></th>
                  <td><span className="mono">{safe(r.key)}</span></td>
                  <td className="c-num">{fmt(r.value)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableFrame>
      ) : null}
    </>
  );
}

function Pause({ trip }: { trip: Trip }) {
  const built = tripCommands(trip);
  const extend = built?.extends ?? false;
  return (
    <>
      <div className="att att-fail pause">
        <p className="with-badge"><Badge tone="fail" shape="paused">{`Paused, ${safe(trip.reason ?? "unknown")}`}</Badge></p>
        <p>
          {trip.limit ? <>{"Ceiling "}<K>{trip.limit}</K>{" reached: "}</> : null}
          {trip.count !== null ? `${fmt(trip.count)} of ${fmt(trip.value ?? 0)}${trip.limit && Object.hasOwn(LIMIT_UNITS, trip.limit) ? ` ${LIMIT_UNITS[trip.limit]}` : ""}` : "its limit"}
          {trip.task ? <>{" in task "}<K>{trip.task}</K></> : null}
          {". "}
          {trip.trip ? <>{"Trip "}<K>{trip.trip}</K>{". "}</> : null}
        </p>
        {trip.since ? <p><Time iso={trip.since} now={deviceNow()} date /></p> : null}
      </div>
      {built ? (
        <CliBlock
          role={<>needs the <span className="mono">sponsor</span> role and your card</>}
          intro={extend ? "At the device, to resume the held task with a higher ceiling:" : "At the device, to resume the held task:"}
          commands={[{ text: built.release, placeholder: built.extends ? "N" : undefined, label: "Copy the resume command" }, { text: built.end, label: "Copy the end command" }]}
          hints={[extend ? <><var className="ph">N</var>{` is yours to choose, at most ${fmt(trip.value ?? 0)}. To end the held task instead, any named operator:`}</> : "To end the held task instead, any named operator:"]}
          outro={<>The CLI asks you to type the agent&apos;s name, then your PIN once, and records <code className="k">runaway_released</code>. The console cannot release a trip.</>}
        />
      ) : trip.trip ? (
        <p className="ev pad">{MALFORMED_TRIP}</p>
      ) : (
        <p className="ev pad">No trip id is recorded for this pause, so no command releases it from here.</p>
      )}
    </>
  );
}

export function AgentPage({ name }: { name: string }) {
  const valid = AGENT_NAME.test(name);
  const res = useResource<AgentItem>(valid ? `/api/agents/${encodeURIComponent(name)}` : null, 30);
  const approvals = useResource<Approvals>(valid ? "/api/approvals" : null, 15);
  const entries = useAgentEntries(valid ? name : null);
  const agent = res.data;
  const now = deviceNow();
  const word = agent ? pausedWord(agent) : null;
  const trips = approvals.data && Array.isArray(approvals.data.trips) ? approvals.data.trips.filter((t) => t.agent === name) : [];
  const commands = agentCommands(name);
  const limit = agent ? tokenLimit(agent) : undefined;
  const budget = agent?.budget_used_today ?? null;
  const asOf = res.at ? `${utcTime(new Date(res.at))} UTC` : null;

  if (!valid) {
    return (
      <>
        <div className="page-head"><div><h1>Agent not found</h1><p className="meta"><Link className="back" href="/agents">Back to Agents</Link></p></div></div>
        <section className="panel" aria-label="No such agent">
          <div className="state">
            <p>No agent has the name in this address.</p>
            <p className="k2">The kernel names an agent with letters, digits, dots, hyphens and underscores, from 1 to 64 characters, starting with a letter or digit.</p>
          </div>
        </section>
      </>
    );
  }

  const unknown = res.failure && res.failure.reason === "bad request" && !agent;
  return (
    <>
      <div className="page-head">
        <div>
          <h1><bdi>{safe(name)}</bdi></h1>
          <p className="meta">
            <Link className="back" href="/agents">Back to Agents</Link>
            {asOf ? ` · as of ${asOf} by the device clock. Refreshes every 30 s.` : ""}
          </p>
        </div>
        <div className="head-act">
          <Button className="btn quiet" onPress={() => { void res.refresh(); void approvals.refresh(); }}><Icon name="refresh" />Refresh</Button>
        </div>
      </div>
      {unknown ? (
        <section className="panel" aria-label="No such agent">
          <div className="state">
            <p>The kernel lists no agent with this name.</p>
            <p className="k2">An agent is listed once it is registered or has a manifest, a suspension or a pause. <Link href="/agents">Back to Agents</Link></p>
          </div>
        </section>
      ) : !agent ? (
        <section className="panel"><Unread loading={res.loading} failure={res.failure} retryIn={res.retryIn} /></section>
      ) : (
        <div className="cols">
          <div>
            {word !== null ? (
              <section className="panel" aria-labelledby="pause-h">
                <div className="panel-head">
                  <h2 id="pause-h">Runaway trip</h2>
                  <span className="panel-meta"><Link href="/approvals">Open Approvals</Link></span>
                </div>
                {trips.length > 0 ? (
                  trips.map((t, i) => (<Pause key={`${t.trip}-${i}`} trip={t} />))
                ) : (
                  <div className="state">
                    {approvals.data ? <p>No open trip record is listed for this agent. The pause is held by a record the kernel could not match to a trip.</p> : <p className="sub">Reading from the kernel</p>}
                    <p className="k2">The reason the kernel gives is <K>{word}</K>.</p>
                  </div>
                )}
              </section>
            ) : null}
            <section className="panel" aria-labelledby="mf-h">
              <div className="panel-head">
                <h2 id="mf-h">Manifest</h2>
                <span className="panel-meta">from <span className="mono">agent</span></span>
              </div>
              <StaleStrip at={res.at} failure={res.failure} />
              <Facts agent={agent} stale={res.stale} at={res.at} now={now} />
              {agent.manifest === "does not check" ? (
                <p className="panel-foot">{heldWord(agent) !== null ? `The kernel does not check a manifest while its agent is ${heldWord(agent)}, so it gives no manifest facts until the hold is lifted. ` : "The kernel gives no manifest facts for a manifest that does not check, and never shows the file's own claims as facts. "}Run <code className="k">ns-bos agents check</code> with the agent&apos;s name to read the reason in full.</p>
              ) : null}
            </section>
            <section className="panel" aria-labelledby="lim-h">
              <div className="panel-head">
                <h2 id="lim-h">Limits</h2>
                <span className="panel-meta">signed in the manifest</span>
              </div>
              <Limits agent={agent} />
            </section>
            <section className="panel" aria-labelledby="cmd-h">
              <div className="panel-head"><h2 id="cmd-h">Suspend or resume</h2></div>
              {commands ? (
                agent.suspended === true ? (
                  <CliBlock
                    role={<>needs the <span className="mono">sponsor</span> role and your card</>}
                    intro="At the device, to lift the suspension:"
                    commands={[{ text: commands.resume, label: "Copy the resume command" }]}
                    outro="The CLI asks for your PIN once. The console cannot lift a suspension."
                  />
                ) : (
                  <CliBlock
                    role="needs a named operator and your card"
                    intro="At the device, to stop the agent at once:"
                    commands={[{ text: commands.suspend, copy: commands.suspendCopy, placeholder: "TEXT", label: "Copy the suspend command" }]}
                    hints={[<><var className="ph">TEXT</var>{" is the reason, kept with the record. The copied command ends at --reason, so the CLI refuses it until you type one."}</>]}
                    outro="The CLI asks for your PIN once. The console cannot suspend an agent."
                  />
                )
              ) : (
                <div className="state">No command is shown for a name the kernel does not use.</div>
              )}
            </section>
            <section className="panel" aria-labelledby="ev-h">
              <div className="panel-head">
                <h2 id="ev-h">Recent audit entries</h2>
                <span className="panel-meta">{agentAuditHref(name) ? <Link href={agentAuditHref(name) as string}>Entries by this agent</Link> : null}</span>
              </div>
              {entries.entries ? (
                entries.entries.length === 0 ? (
                  <div className="state">No sponsorship, registration, suspension or trip entry names this agent in the newest part of the log.</div>
                ) : (
                  <TableFrame label="Recent audit entries for this agent">
                    <table className="data lim" aria-label="Recent audit entries for this agent">
                      <thead><tr><th scope="col">Time (UTC)</th><th scope="col">Action</th><th scope="col">Actor</th><th scope="col">Integrity</th><th scope="col">Entry</th></tr></thead>
                      <tbody>
                        {entries.entries.map((e) => {
                          const href = entryHref(e);
                          return (
                            <tr key={e.offset}>
                              <th scope="row" className="num">{(() => { const d = parse(e.timestamp); return d ? `${utcDate(d)} ${utcTime(d)}` : "Not available"; })()}</th>
                              <td><K>{e.action}</K></td>
                              <td><K>{e.actor}</K></td>
                              <td>{integrity(e)}</td>
                              <td>{href ? <Link href={href}>{`Open entry ${(e.hash ?? "").slice(0, 8)}`}</Link> : <span className="sub">No link</span>}</td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </TableFrame>
                )
              ) : (
                <Unread loading={entries.loading} failure={entries.failure} retryIn={null} />
              )}
              <div className="panel-foot">Entries are read from the newest part of the log, one action at a time, and kept when they name this agent. Each shows whether its own MAC checks.</div>
            </section>
          </div>
          <div>
            <section className="panel" aria-labelledby="st-h">
              <div className="panel-head"><h2 id="st-h">Status</h2></div>
              <dl className="ledger two">
                <dt>Pause</dt>
                <dd className="v"><StateBadges agent={agent} stale={res.stale} /></dd>
                <dt>Suspension</dt>
                <dd className="v">{agent.suspended === true ? <Badge tone="caution" shape="unverified">Suspended</Badge> : agent.suspended === false ? "Not suspended" : na}</dd>
                <dt>Tokens today</dt>
                <dd className="v">{budget && typeof budget.tokens === "number" ? <Meter label={`Tokens today for ${safe(name)}`} value={budget.tokens} max={limit} /> : <span className="sub">No gateway meter</span>}</dd>
                <dt>Requests today</dt>
                <dd className="v">{budget && typeof budget.requests === "number" ? <span className="num">{fmt(budget.requests)}</span> : <span className="sub">No gateway meter</span>}</dd>
                {budget?.day ? (<><dt>Meter day</dt><dd className="v"><span className="num">{safe(budget.day)}</span><span className="sub">{" UTC"}</span></dd></>) : null}
              </dl>
            </section>
          </div>
        </div>
      )}
    </>
  );
}
