import { Button, Cell, Column, Link, Row, Table, TableBody, TableHeader } from "react-aria-components";
import { deviceNow, type AgentItem, type Agents } from "../lib/api";
import { daysUntil, heldWord, limitsKnown, limitsLines, pausedWord, tokenLimit } from "../lib/agents";
import { parse, plural, safe, utcClock, utcDate, utcTime } from "../lib/format";
import { agentHref } from "../lib/links";
import { useResource } from "../lib/resource";
import { useRouter } from "../lib/router";
import { Badge } from "../components/Badge";
import { K } from "../components/Code";
import { Icon } from "../components/Icon";
import { Meter } from "../components/Meter";
import { StaleStrip, Unread } from "../components/States";
import { TableFrame } from "../components/Table";

const na = <span className="na">Not available</span>;

/** Models by name, at most two, then how many more. */
export function ModelNames({ models }: { models: string[] | null | undefined }) {
  if (!models) return na;
  if (models.length === 0) return <span className="sub">None listed</span>;
  return (
    <span className="list-k">
      {models.slice(0, 2).map((m) => (<K key={m}>{m}</K>))}
      {models.length > 2 ? <span className="sub">{`+ ${models.length - 2}`}</span> : null}
    </span>
  );
}

/** The agent's pause, suspension and the manifest check as badges. */
export function StateBadges({ agent, stale }: { agent: AgentItem; stale: boolean }) {
  const word = pausedWord(agent);
  if (word !== null) return <Badge tone="fail" shape="paused">{`Paused, ${safe(word)}`}</Badge>;
  if (agent.suspended === true) return <Badge tone="caution" shape="unverified">Suspended</Badge>;
  if (agent.suspended === null) return <span className="na">Not available</span>;
  return stale ? <span className="sub">Not paused when last read</span> : <span>Not paused</span>;
}

export function ManifestBadge({ agent, stale, at }: { agent: AgentItem; stale: boolean; at: number | null }) {
  if (agent.manifest === "checks") {
    return stale ? <Badge tone="neutral" shape="stale">{at ? `Checks at ${utcClock(new Date(at))}` : "Checks, stale"}</Badge> : <Badge tone="pass" shape="pass">Checks</Badge>;
  }
  const held = heldWord(agent);
  if (held !== null) return <Badge tone="neutral" shape="na">{`Not checked while ${held}`}</Badge>;
  if (agent.manifest === "does not check") return <Badge tone="fail" shape="fail">Does not check</Badge>;
  return na;
}

/** The dates of a manifest's signature, with a caution when sponsorship ends within 14 days. */
export function Sponsorship({ agent, now }: { agent: AgentItem; now: number }) {
  const signed = parse(agent.signed_at);
  const ends = parse(agent.not_after);
  if (!signed && !ends) return na;
  const left = daysUntil(agent.not_after, now);
  return (
    <span className="cell-stack">
      <span className="num">{signed ? `Signed ${utcDate(signed)}` : "Signed time not available"}</span>
      <span className="num sub">{ends ? `Sponsorship ends ${utcDate(ends)}` : "End not available"}</span>
      {left !== null && left <= 14 ? <Badge tone="caution" shape="unverified">{left < 0 ? "Sponsorship ended" : "Ends within 14 days"}</Badge> : null}
    </span>
  );
}

export function AgentsPage() {
  const router = useRouter();
  const res = useResource<Agents>("/api/agents", 30);
  const data = res.data;
  const now = deviceNow();
  const asOf = res.at ? `${utcTime(new Date(res.at))} UTC` : null;
  const list = data ? data.agents : [];
  const paused = list.filter((a) => pausedWord(a) !== null).length;

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Agents</h1>
          <p className="meta">{asOf ? `As of ${asOf} by the device clock. Refreshes every 30 s.` : "Which agents may run, under whose signature, and what each has used today."}</p>
        </div>
        <div className="head-act">
          <Button className="btn quiet" onPress={() => { void res.refresh(); }}><Icon name="refresh" />Refresh</Button>
        </div>
      </div>
      <section className="panel" aria-labelledby="ag-h">
        <div className="panel-head">
          <h2 id="ag-h">Agents</h2>
          {data ? <span className="panel-meta">{`${plural(list.length, "agent")}${paused > 0 ? `, ${paused} paused` : ""} · from `}<span className="mono">agents</span></span> : null}
        </div>
        <StaleStrip at={res.at} failure={res.failure} />
        {data && data.readable === false ? <div className="strip" role="status">The agent registry could not be read. Agents with a manifest, a suspension or a pause are still listed.</div> : null}
        {!data ? (
          <Unread loading={res.loading} failure={res.failure} retryIn={res.retryIn} />
        ) : list.length === 0 ? (
          <div className="state">
            <p>No agent is registered.</p>
            <p className="k2">Agents are sponsored at the CLI with <code className="k">ns-bos agents sponsor</code>.</p>
          </div>
        ) : (
          <TableFrame label="Agents">
            <Table
              aria-label="Agents"
              className="tbl"
              onRowAction={(key) => {
                const agent = list.find((a, i) => `${i}-${a.name}` === key);
                const href = agent ? agentHref(agent.name) : null;
                if (href) router.navigate(href);
              }}
            >
              <TableHeader>
                <Column isRowHeader id="agent">Agent</Column>
                <Column id="state">Status</Column>
                <Column id="manifest">Manifest</Column>
                <Column id="sponsor">Sponsor and signature</Column>
                <Column id="models">Models</Column>
                <Column id="tokens">Tokens today</Column>
                <Column id="requests">Requests today</Column>
                <Column id="limits">Limits</Column>
              </TableHeader>
              <TableBody items={list.map((a, i) => ({ a, id: `${i}-${a.name}` }))} dependencies={[res.stale, res.at]}>
                {({ a, id }) => {
                  const href = agentHref(a.name);
                  const budget = a.budget_used_today;
                  const limit = tokenLimit(a);
                  const lines = limitsLines(a.limits);
                  return (
                    <Row id={id} textValue={safe(a.name)}>
                      <Cell>
                        <span className="cell-stack">
                          {href ? <Link href={href}><bdi className="mono">{safe(a.name)}</bdi></Link> : <span className="mono"><bdi>{safe(a.name)}</bdi></span>}
                          {href ? null : <span className="sub">No page for this name</span>}
                          {a.registered === false ? <span className="sub">not registered</span> : null}
                        </span>
                      </Cell>
                      <Cell><StateBadges agent={a} stale={res.stale} /></Cell>
                      <Cell>
                        <span className="cell-stack">
                          <ManifestBadge agent={a} stale={res.stale} at={res.at} />
                          {a.manifest === "does not check" && a.detail && heldWord(a) === null ? <span className="sub">{"Reason "}<K>{a.detail}</K></span> : null}
                        </span>
                      </Cell>
                      <Cell>
                        {a.sponsor ? <span className="cell-stack"><span>{safe(a.sponsor.name)}</span><K>{a.sponsor.user}</K><Sponsorship agent={a} now={now} /></span> : na}
                      </Cell>
                      <Cell><ModelNames models={a.models} /></Cell>
                      <Cell>
                        {budget && typeof budget.tokens === "number" ? <Meter label={`Tokens today for ${safe(a.name)}`} value={budget.tokens} max={limit} /> : <span className="sub">No gateway meter</span>}
                      </Cell>
                      <Cell>
                        {budget && typeof budget.requests === "number" ? <span className="num">{budget.requests.toLocaleString("en-US")}</span> : <span className="sub">No gateway meter</span>}
                      </Cell>
                      <Cell>{!limitsKnown(a) ? na : lines.length > 0 ? <span className="cell-stack">{lines.map((l) => (<span key={l} className="num">{l}</span>))}</span> : <span className="sub">None set</span>}</Cell>
                    </Row>
                  );
                }}
              </TableBody>
            </Table>
          </TableFrame>
        )}
        {data && list.length > 0 ? (
          <div className="panel-foot">
            A manifest that does not check gives no facts: its own claims are never shown as the agent&apos;s. Open an agent to see its tools, limits, trips and recent audit entries.
          </div>
        ) : null}
      </section>
    </>
  );
}
