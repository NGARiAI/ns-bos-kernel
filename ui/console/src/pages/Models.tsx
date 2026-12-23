import { Button, Cell, Column, Link, Row, Table, TableBody, TableHeader } from "react-aria-components";
import { deviceNow, type Budget, type GatewayAgent, type GatewayLimits, type ModelItem, type Models } from "../lib/api";
import { count, parse, plural, safe, utcDate, utcTime } from "../lib/format";
import { agentHref, isDigest } from "../lib/links";
import { useResource } from "../lib/resource";
import { Badge } from "../components/Badge";
import { K } from "../components/Code";
import { Hash } from "../components/Hash";
import { Icon } from "../components/Icon";
import { Meter } from "../components/Meter";
import { MANIFEST, SIGNED, WordBadge } from "../components/Signed";
import { StaleStrip, Unread } from "../components/States";
import { TableFrame } from "../components/Table";
import { Time } from "../components/Time";

const na = <span className="na">Not available</span>;
const isErr = (v: unknown): v is { error: string } => typeof v === "object" && v !== null && "error" in v;

/** "Day ends 00:00 UTC (19:00 your local time)." for the UTC day the device clock is in. */
function dayEnds(now: number): string {
  const d = new Date(now);
  const end = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + 1));
  const two = (n: number) => String(n).padStart(2, "0");
  return `Day ends 00:00 UTC (${two(end.getHours())}:${two(end.getMinutes())} your local time).`;
}

function Matches({ m }: { m: ModelItem }) {
  if (m.matches_ollama_manifest === true) return <span>Yes</span>;
  if (m.matches_ollama_manifest === false) return <Badge tone="fail" shape="fail">Does not match</Badge>;
  return <span className="sub">No file hashed</span>;
}

function Digest({ m }: { m: ModelItem }) {
  if (isDigest(m.sha256)) return <Hash value={m.sha256} what={`SHA-256 of ${safe(m.name)}`} />;
  return (
    <span className="cell-stack">
      <span className="sub">Not readable</span>
      {m.note ? <span className="sub wrapcell">{safe(m.note)}</span> : null}
    </span>
  );
}

/** "100,000 tokens a day, 10 requests a minute" for the limits a model has of its own. */
function modelLimitWords(l: GatewayLimits | null | undefined): string {
  const parts: string[] = [];
  if (l && typeof l.tokens_per_day === "number") parts.push(`${count(l.tokens_per_day)} tokens a day`);
  if (l && typeof l.requests_per_minute === "number") parts.push(`${count(l.requests_per_minute)} requests a minute`);
  return parts.length > 0 ? parts.join(", ") : "no limit of its own";
}

function usage(budgets: Models["budgets"], name: string): Budget | null {
  if (!budgets || typeof budgets !== "object" || !Object.hasOwn(budgets, name)) return null;
  const b = budgets[name];
  return b && typeof b === "object" ? b : null;
}

export function ModelsPage() {
  const res = useResource<Models>("/api/models", 30);
  const data = res.data;
  const now = deviceNow();
  const asOf = res.at ? `${utcTime(new Date(res.at))} UTC` : null;
  const reg = data ? data.models : null;
  const manifest = reg ? reg.manifest : null;
  const items = reg && Array.isArray(reg.items) ? reg.items : [];
  const gw = data ? data.gateway : null;
  const rows: GatewayAgent[] = gw && Array.isArray(gw.agents) ? gw.agents : [];
  const today = utcDate(new Date(now));
  const meterEmpty = !data || !data.budgets || Object.keys(data.budgets).length === 0;
  const signedAt = parse(manifest?.signed_at);

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Models and budgets</h1>
          <p className="meta">{asOf ? `As of ${asOf} by the device clock. Refreshes every 30 s. The kernel keeps this read for 60 s.` : "Which models agents may use, whether they are the signed ones, and how much each agent has used today."}</p>
        </div>
        <div className="head-act">
          <Button className="btn quiet" onPress={() => { void res.refresh(); }}><Icon name="refresh" />Refresh</Button>
        </div>
      </div>
      {!data || !reg || !gw ? (
        <section className="panel"><Unread loading={res.loading} failure={res.failure} retryIn={res.retryIn} /></section>
      ) : (
        <>
          <section className="panel" aria-labelledby="mf-h">
            <div className="panel-head">
              <h2 id="mf-h">Signed model manifest</h2>
              <span className="panel-meta">from <span className="mono">models</span></span>
            </div>
            <StaleStrip at={res.at} failure={res.failure} />
            <dl className="ledger two">
              <dt>State</dt>
              <dd className="v"><WordBadge table={MANIFEST} value={manifest?.state} />{res.stale ? <span className="sub">{" Not current"}</span> : null}</dd>
              <dt>Reason</dt>
              <dd className="v">{manifest?.reason ? <K>{manifest.reason}</K> : <span className="sub">None given</span>}</dd>
              <dt>Signer</dt>
              <dd className="v">{isDigest(manifest?.signer) ? <Hash value={manifest?.signer} what="SHA-256 fingerprint of the signing key" /> : <span className="sub">No signer while the manifest is not verified</span>}</dd>
              <dt>Signed at</dt>
              <dd className="v">{signedAt ? <Time iso={manifest?.signed_at} date /> : <span className="sub">Not given</span>}</dd>
              <dt>Required by environment</dt>
              <dd className="v">
                {manifest?.required_by_environment === true ? "Yes" : manifest?.required_by_environment === false ? "No" : na}
                {manifest?.required_by_environment === true && manifest.state === "no key pinned" ? <p className="sub">The kernel refuses every model while the environment requires signed models and no key is pinned.</p> : null}
              </dd>
            </dl>
          </section>

          <section className="panel" aria-labelledby="md-h">
            <div className="panel-head">
              <h2 id="md-h">Models</h2>
              <span className="panel-meta">{`${plural(items.length, "model")} in the registry · from `}<span className="mono">models</span></span>
            </div>
            <StaleStrip at={res.at} failure={res.failure} />
            <p className="sub pad">No hash is compared with a digest a vendor published. The signed digest is the digest the engine reports for the model: for Ollama its model digest, not the file&apos;s; for llama.cpp and vLLM the file&apos;s. The two are not compared here. The gateway compares the signed digest with the engine&apos;s at each selection, but only while a key is pinned.</p>
            {reg.readable === false ? <div className="strip" role="status">{`The model registry was not read${reg.error ? `: ${safe(reg.error)}` : ""}.`}</div> : null}
            {items.length === 0 ? (
              <div className="state">
                <p>{reg.readable === false ? "No model is shown because the registry was not read." : "No model is registered."}</p>
              </div>
            ) : (
              <TableFrame label="Models">
                <Table aria-label="Models" className="tbl">
                  <TableHeader>
                    <Column isRowHeader id="name">Model</Column>
                    <Column id="signed">In the signed manifest</Column>
                    <Column id="match">Matches Ollama&apos;s manifest</Column>
                    <Column id="sha">SHA-256 of the file</Column>
                    <Column id="ssha">Signed SHA-256</Column>
                    <Column id="facts">Engine, size, quantization, status</Column>
                  </TableHeader>
                  <TableBody items={items.map((m, i) => ({ m, id: `${i}-${m.name}` }))} dependencies={[res.stale, res.at]}>
                    {({ m, id }) => (
                      <Row id={id} textValue={safe(m.name)}>
                        <Cell><K>{m.name}</K></Cell>
                        <Cell><WordBadge table={SIGNED} value={m.signed} /></Cell>
                        <Cell><Matches m={m} /></Cell>
                        <Cell><Digest m={m} /></Cell>
                        <Cell>{isDigest(m.signed_sha256) ? <Hash value={m.signed_sha256} what={`signed SHA-256 of ${safe(m.name)}`} /> : <span className="sub">None</span>}</Cell>
                        <Cell>
                          <span className="cell-stack">
                            <span>{m.engine ? <K>{m.engine}</K> : na}</span>
                            <span className="num">{typeof m.size_gb === "number" ? `${m.size_gb} GB` : "Size not available"}</span>
                            <span className="num">{m.quantization ? safe(m.quantization) : "Quantization not available"}</span>
                            <span>{m.status ? safe(m.status) : "Status not available"}</span>
                          </span>
                        </Cell>
                      </Row>
                    )}
                  </TableBody>
                </Table>
              </TableFrame>
            )}
          </section>

          <section className="panel" aria-labelledby="bd-h">
            <div className="panel-head">
              <h2 id="bd-h">Budgets</h2>
              <span className="panel-meta">{`${plural(rows.length, "agent")} · from `}<span className="mono">models</span></span>
            </div>
            <StaleStrip at={res.at} failure={res.failure} />
            <p className="sub pad">{`${dayEnds(now)} The request limit counts over ${typeof gw.meter?.rate_window_seconds === "number" ? `${gw.meter.rate_window_seconds} s` : "its window"}.`}</p>
            {meterEmpty && rows.length > 0 ? <div className="strip" role="status">{gw.on === false ? "The gateway is off and its meter holds no count." : "The gateway meter holds no count, or it could not be read."}</div> : null}
            {rows.length === 0 ? (
              <div className="state">
                <p>No agent has a manifest that checks and sets gateway limits.</p>
                <p className="k2">A budget is read from a version 2 manifest that checks. Open Agents to see each agent&apos;s manifest.</p>
              </div>
            ) : (
              <TableFrame label="Budgets">
                <Table aria-label="Budgets" className="tbl">
                  <TableHeader>
                    <Column isRowHeader id="agent">Agent</Column>
                    <Column id="tokens">Tokens today</Column>
                    <Column id="req">Requests today</Column>
                    <Column id="rpm">Requests per minute</Column>
                    <Column id="named">Models named</Column>
                    <Column id="signed">Of them in the signed manifest</Column>
                  </TableHeader>
                  <TableBody items={rows.map((a, i) => ({ a, id: `${i}-${a.name}` }))} dependencies={[res.stale, res.at]}>
                    {({ a, id }) => {
                      const href = agentHref(a.name);
                      const b = usage(data.budgets, a.name);
                      const named = Array.isArray(a.models_named) ? a.models_named : null;
                      const signed = Array.isArray(a.models_signed) ? a.models_signed : null;
                      const limit = typeof a.tokens_per_day === "number" ? a.tokens_per_day : a.tokens_per_day === null ? null : undefined;
                      const old = !!b && typeof b.day === "string" && b.day !== today;
                      const own = a.model_limits && typeof a.model_limits === "object" ? Object.entries(a.model_limits) : [];
                      const none = meterEmpty ? "No meter reading" : "None used today (UTC)";
                      return (
                        <Row id={id} textValue={safe(a.name)}>
                          <Cell>{href ? <Link href={href}><bdi className="mono">{safe(a.name)}</bdi></Link> : <span className="cell-stack"><span className="mono"><bdi>{safe(a.name)}</bdi></span><span className="sub">No page for this name</span></span>}</Cell>
                          <Cell>
                            {b && typeof b.tokens === "number" ? (
                              <span className="cell-stack">
                                <Meter label={`Tokens today for ${safe(a.name)}`} value={b.tokens} max={limit} />
                                {old ? <span className="sub">{`The device clock and the kernel disagree on the day (meter day ${safe(b.day)})`}</span> : null}
                              </span>
                            ) : (
                              <span className="sub">{none}</span>
                            )}
                          </Cell>
                          <Cell>{b && typeof b.requests === "number" ? <span className="num">{count(b.requests)}</span> : <span className="sub">{none}</span>}</Cell>
                          <Cell>{typeof a.requests_per_minute === "number" ? <span className="num">{count(a.requests_per_minute)}</span> : <span className="sub">None set</span>}</Cell>
                          <Cell>
                            <span className="cell-stack">
                              {named ? (named.length === 0 ? <span className="sub">None</span> : <span className="list-k">{named.map((m) => (<K key={m}>{m}</K>))}</span>) : na}
                              {own.map(([model, l]) => (
                                <span key={model} className="sub num">{`${safe(model)}: ${modelLimitWords(l)}`}</span>
                              ))}
                            </span>
                          </Cell>
                          <Cell>
                            {named && signed ? (
                              <span className="cell-stack">
                                <span className="num">{`${signed.length} of ${named.length}`}</span>
                                {signed.length > 0 ? <span className="list-k">{signed.map((m) => (<K key={m}>{m}</K>))}</span> : null}
                              </span>
                            ) : na}
                          </Cell>
                        </Row>
                      );
                    }}
                  </TableBody>
                </Table>
              </TableFrame>
            )}
            <div className="panel-foot">A bar shows tokens used against the manifest&apos;s daily limit. It is not a score and has no colour of its own.</div>
          </section>

          <section className="panel" aria-labelledby="gw-h">
            <div className="panel-head">
              <h2 id="gw-h">Gateway</h2>
              <span className="panel-meta">from <span className="mono">models</span></span>
            </div>
            <StaleStrip at={res.at} failure={res.failure} />
            <dl className="ledger two">
              <dt>Gateway</dt>
              <dd className="v">{gw.on === true ? "On" : gw.on === false ? "Off" : na}</dd>
              <dt>Kernel version</dt>
              <dd className="v num">{gw.version ? safe(gw.version) : na}</dd>
              <dt>Engine</dt>
              <dd className="v">
                {gw.engine?.kind ? <K>{gw.engine.kind}</K> : na}
                {gw.engine?.address ? <>{" at "}<span className="mono">{safe(gw.engine.address)}</span></> : null}
                {gw.engine?.problem ? <p className="sub">{`The kernel could not read the engine address: ${safe(gw.engine.problem)}`}</p> : null}
              </dd>
              <dt>Engine users</dt>
              <dd className="v">
                {isErr(gw.engine_user_ids) || !gw.engine_user_ids ? na : gw.engine_user_ids.problem ? <span>{`Not read: ${safe(gw.engine_user_ids.problem)}`}</span> : gw.engine_user_ids.set && Array.isArray(gw.engine_user_ids.users) ? <span className="num">{gw.engine_user_ids.users.map((u) => safe(u)).join(", ") || "None named"}</span> : <span className="sub">Not set</span>}
              </dd>
              <dt>Model signing</dt>
              <dd className="v"><WordBadge table={MANIFEST} value={gw.signing} /></dd>
              <dt>Meter period</dt>
              <dd className="v">{gw.meter?.period ? safe(gw.meter.period) : na}</dd>
              <dt>Request window</dt>
              <dd className="v num">{typeof gw.meter?.rate_window_seconds === "number" ? `${gw.meter.rate_window_seconds} s` : "Not available"}</dd>
            </dl>
          </section>
        </>
      )}
    </>
  );
}
