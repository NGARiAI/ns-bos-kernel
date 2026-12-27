import { useEffect, useState, type ReactNode } from "react";
import { Button, Cell, Column, Link, Row, Table, TableBody, TableHeader } from "react-aria-components";
import { call, deviceNow, has, type Aibom, type AuditPage, type BomAgent, type Posture } from "../lib/api";
import { ago, count, parse, plural, safe, utcTime } from "../lib/format";
import { agentHref, auditHref, isDigest } from "../lib/links";
import { useResource } from "../lib/resource";
import { useSession } from "../lib/session";
import { Badge } from "../components/Badge";
import { K } from "../components/Code";
import { Hash, HashFull } from "../components/Hash";
import { Icon } from "../components/Icon";
import { MANIFEST, SIGNED, WordBadge } from "../components/Signed";
import { StaleStrip, Unread } from "../components/States";
import { TableFrame } from "../components/Table";
import { Time } from "../components/Time";

const na = <span className="na">Not available</span>;
const held = <span className="sub">No value held</span>;

/** The kernel allows an export only while the last posture run is younger than this. */
const POSTURE_FRESH_SECONDS = 600;
/** The kernel allows one export a minute for a session. */
const EXPORT_GAP_MS = 60000;

/** Facts the console process may report, in the order the AI-BOM lists them. */
const REPORTED: { key: string; label: string }[] = [
  { key: "package_version", label: "Console package version" },
  { key: "openssl_version", label: "TLS library" },
  { key: "openssl_providers", label: "TLS library providers" },
  { key: "ui_asset_manifest_sha256", label: "UI asset manifest SHA-256" },
  { key: "package_lock_sha256", label: "Package lock SHA-256" },
  { key: "package_lock_packages", label: "Packages in the lock" },
  { key: "frontend_sbom", label: "Front-end SBOM" },
  { key: "frontend_sbom_sha256", label: "Front-end SBOM SHA-256" },
  { key: "server_certificate_sha256", label: "Server certificate SHA-256" },
  { key: "server_certificate_not_after", label: "Server certificate ends" },
  { key: "tls_versions_offered", label: "TLS versions offered" },
];

/** A fact the console reported, as text or a digest; a value of no known shape as its JSON text. */
function Reported({ name, value }: { name: string; value: unknown }) {
  if (value === null || value === undefined) return held;
  if (isDigest(value)) return <Hash value={value} what={name} />;
  if (Array.isArray(value)) return value.length === 0 ? <span className="sub">None</span> : <span className="list-k">{value.map((v, i) => (<K key={i}>{typeof v === "string" ? v : JSON.stringify(v)}</K>))}</span>;
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") return <span className="mono">{safe(value)}</span>;
  return <span className="mono">{safe(JSON.stringify(value))}</span>;
}

const NO_VERIFY = "the newest hello does not verify under the audit key";
const NO_HELLO = "no hello in the last 8 MiB of the log";

/** Why the console process's report is missing or not taken, in the kernel's own words. A report that
 *  fails its check, or a log that cannot be read, is a caution; a log that holds no hello is a note. */
function ReportedNote({ reported }: { reported: Record<string, unknown> }) {
  const label = typeof reported.label === "string" && reported.label !== "" ? safe(reported.label) : "reported by the console process";
  const lead = label.charAt(0).toUpperCase() + label.slice(1);
  const reason = typeof reported.reason === "string" && reported.reason !== "" ? reported.reason : null;
  if (reported.read === false) {
    return <div className="strip" role="status">{`${lead}: the audit log could not be read for it${reason ? ` (${safe(reason)})` : ""}.`}</div>;
  }
  if (reason === null) return null;
  if (reason === NO_HELLO) return <p className="sub pad">{`${lead}: the last 8 MiB of the audit log hold no hello from the console process, so nothing is shown.`}</p>;
  if (reason === NO_VERIFY) return <div className="strip" role="status">{`${lead}: the newest hello does not verify under the audit key, so nothing is shown from it.`}</div>;
  return <div className="strip" role="status">{`${lead}: ${safe(reason)}.`}</div>;
}

function manifestBadge(a: BomAgent): ReactNode {
  if (a.manifest === "checks") return <Badge tone="pass" shape="pass">Checks</Badge>;
  if (a.manifest === "does not check") return <Badge tone="fail" shape="fail">Does not check</Badge>;
  return na;
}

type Recorded = { state: "waiting" } | { state: "none" } | { state: "found"; digest: string | null; at: string | null };

/** The page looks for the export's entry every few seconds, for as long as the kernel's lock between exports (a minute). */
const RECORD_POLL_MS = 3000;
const RECORD_TRIES = 20;

function Exports() {
  const session = useSession();
  const posture = useResource<Posture>(session.operator ? "/api/posture" : null, 30);
  const [requested, setRequested] = useState<number | null>(null);
  const [tick, setTick] = useState(deviceNow());
  const [recorded, setRecorded] = useState<Recorded | null>(null);
  useEffect(() => {
    if (requested === null) return;
    const id = window.setInterval(() => setTick(deviceNow()), 1000);
    return () => window.clearInterval(id);
  }, [requested]);

  // After a click, the page reads the audit log for the entry the kernel writes for the export.
  useEffect(() => {
    if (requested === null) return;
    let alive = true;
    setRecorded({ state: "waiting" });
    const look = async () => {
      const out = await call<AuditPage>("/api/audit?action=console_export&limit=5", { poll: true });
      if (!alive) return true;
      if (out.ok) {
        const mine = out.result.entries
          .filter((e) => { const t = parse(e.timestamp); return t !== null && t.getTime() >= requested - 5000 && e.actor === session.user; })
          .sort((a, b) => (b.timestamp ?? "").localeCompare(a.timestamp ?? ""))[0];
        if (mine) {
          const digest = mine.details && isDigest(mine.details.sha256) ? mine.details.sha256 : null;
          setRecorded({ state: "found", digest, at: mine.timestamp ?? null });
          return true;
        }
      }
      return false;
    };
    let tries = 0;
    const timer = window.setInterval(async () => {
      tries += 1;
      if (await look()) window.clearInterval(timer);
      else if (tries >= RECORD_TRIES) {
        window.clearInterval(timer);
        if (alive) setRecorded({ state: "none" });
      }
    }, RECORD_POLL_MS);
    return () => { alive = false; window.clearInterval(timer); };
  }, [requested]);

  const p = posture.data;
  const age = has(p) && posture.at ? p.age_seconds + (deviceNow() - posture.at) / 1000 : null;
  const fresh = has(p) && !p.stale && age !== null && age <= POSTURE_FRESH_SECONDS;
  const waiting = requested !== null && tick - requested < EXPORT_GAP_MS;
  const done = requested !== null ? parse(new Date(requested).toISOString()) : null;
  const exportEntries = auditHref({ action: "console_export" });

  return (
    <section className="panel" aria-labelledby="ex-h">
      <div className="panel-head">
        <h2 id="ex-h">Exports</h2>
        <span className="panel-meta">operators only</span>
      </div>
      <div className="pad">
        <h3>Evidence export</h3>
        <p>
          One file with the AI-BOM above, the last posture report with <span className="mono">related_requirements</span> on every check and{" "}
          <span className="mono">related_requirements_note</span> where that list is empty, the audit anchor and the console&apos;s settings, with the SHA-256 of what the kernel returned in its <span className="mono">sha256</span> field.
        </p>
        <p className="sub">
          Related requirements point an assessor to the results that may bear on a requirement. A result does not show a requirement is met; the organization&apos;s assessment decides.
        </p>
        {!session.operator ? (
          <p className="sub">An operator can export evidence.</p>
        ) : (
          <>
            <p className="head-act">
              {waiting || !fresh ? (
                <Button className="btn" isDisabled>Export evidence</Button>
              ) : (
                <a className="btn primary" href="/api/export/evidence" download onClick={() => { setRequested(deviceNow()); setTick(deviceNow()); }}>Export evidence</a>
              )}
              {waiting ? <span className="sub" role="status">One export a minute. The next can start in under a minute.</span> : null}
              {!waiting && !fresh && !posture.loading ? (
                <span className="sub" role="status">
                  {!has(p) && posture.failure ? `The posture report could not be read (${safe(posture.failure.reason)}). ` : has(p) && age !== null ? `Run posture first (last run ${ago(age)}). ` : "Run posture first (none has run). "}
                  <Link href="/posture">Open Posture</Link>
                </span>
              ) : null}
            </p>
            {done ? (
              <div className="sub" role="status">
                <p>
                  {`Export asked for at ${utcTime(done)} UTC. The kernel records each export as `}
                  <K>console_export</K>
                  {exportEntries ? <>{". "}<Link href={exportEntries}>Open those entries in the audit log</Link></> : null}
                  {"."}
                </p>
                {recorded?.state === "waiting" ? <p>Looking for the entry in the audit log.</p> : null}
                {recorded?.state === "none" ? <p>Export refused or not recorded: the audit log holds no new console_export entry. Check the file the browser saved, or try again.</p> : null}
                {recorded?.state === "found" ? (
                  recorded.digest ? <HashFull value={recorded.digest} label="SHA-256 of the newest export recorded for you" copy="SHA-256 of the newest export recorded for you" /> : <p>The kernel recorded the export, with no digest that reads as a SHA-256.</p>
                ) : null}
              </div>
            ) : null}
          </>
        )}
      </div>
    </section>
  );
}

export function AiBomPage() {
  const res = useResource<Aibom>("/api/aibom", 60);
  const [json, setJson] = useState(false);
  const data = res.data;
  const asOf = res.at ? `${utcTime(new Date(res.at))} UTC` : null;
  const generated = data ? parse(data.generated_at) : null;
  const models = data && Array.isArray(data.models?.items) ? data.models.items : [];
  const agents = data && Array.isArray(data.agents?.items) ? data.agents.items : [];
  const tools = data && Array.isArray(data.tools) ? data.tools : [];
  const gw = data ? data.gateway : null;
  const con = data ? data.console : null;
  const reported = con?.reported_by_the_console_process ?? {};
  const unread: string[] = [];
  if (data) {
    if (data.models?.readable === false) unread.push(`the model registry${data.models.error ? ` (${safe(data.models.error)})` : ""}`);
    if (data.agents?.readable === false) unread.push(`the agent registry${data.agents.error ? ` (${safe(data.agents.error)})` : ""}`);
    if (con?.readable === false) unread.push(`the console's settings${con.error ? ` (${safe(con.error)})` : ""}`);
  }

  return (
    <>
      <div className="page-head">
        <div>
          <h1>AI-BOM and exports</h1>
          <p className="meta">{asOf ? `As of ${asOf} by the device clock. Refreshes every 60 s.` : "What runs here, in the form an assessor reads, and what can be taken away."}</p>
        </div>
        <div className="head-act">
          <Button className="btn quiet" onPress={() => { void res.refresh(); }}><Icon name="refresh" />Refresh</Button>
        </div>
      </div>
      {!data || !gw || !con ? (
        <section className="panel"><Unread loading={res.loading} failure={res.failure} retryIn={res.retryIn} /></section>
      ) : (
        <>
          <section className="panel" aria-labelledby="bom-h">
            <div className="panel-head">
              <h2 id="bom-h">What the kernel holds</h2>
              <span className="panel-meta">from <span className="mono">aibom</span></span>
            </div>
            <StaleStrip at={res.at} failure={res.failure} />
            <dl className="ledger two">
              <dt>Generated</dt>
              <dd className="v">{generated ? <Time iso={data.generated_at} date now={deviceNow()} /> : na}</dd>
              <dt>Complete</dt>
              <dd className="v">
                {data.complete === true ? "Yes, every source was read" : data.complete === false ? <Badge tone="caution" shape="unverified">Not complete</Badge> : na}
                {unread.length > 0 ? <p className="sub">{`Not read: ${unread.join("; ")}.`}</p> : null}
              </dd>
              <dt>Kernel version</dt>
              <dd className="v num">{gw.version ? safe(gw.version) : na}</dd>
            </dl>
          </section>

          <section className="panel" aria-labelledby="bm-h">
            <div className="panel-head">
              <h2 id="bm-h">Models</h2>
              <span className="panel-meta">{`${plural(models.length, "model")} · `}<Link href="/models">Open Models and budgets</Link></span>
            </div>
            <StaleStrip at={res.at} failure={res.failure} />
            {models.length === 0 ? (
              <div className="state"><p>{data.models?.readable === false ? "No model is shown because the registry was not read." : "No model is registered."}</p></div>
            ) : (
              <TableFrame label="Models in the AI-BOM">
                <Table aria-label="Models in the AI-BOM" className="tbl">
                  <TableHeader>
                    <Column isRowHeader id="name">Model</Column>
                    <Column id="engine">Engine</Column>
                    <Column id="sha">SHA-256 of the file</Column>
                    <Column id="signed">In the signed manifest</Column>
                  </TableHeader>
                  <TableBody items={models.map((m, i) => ({ m, id: `${i}-${m.name}` }))} dependencies={[res.stale, res.at]}>
                    {({ m, id }) => (
                      <Row id={id} textValue={safe(m.name)}>
                        <Cell><K>{m.name}</K></Cell>
                        <Cell>{m.engine ? <K>{m.engine}</K> : na}</Cell>
                        <Cell>{isDigest(m.sha256) ? <Hash value={m.sha256} what={`SHA-256 of ${safe(m.name)}`} /> : <span className="sub">Not readable</span>}</Cell>
                        <Cell><WordBadge table={SIGNED} value={m.signed} /></Cell>
                      </Row>
                    )}
                  </TableBody>
                </Table>
              </TableFrame>
            )}
          </section>

          <section className="panel" aria-labelledby="ba-h">
            <div className="panel-head">
              <h2 id="ba-h">Agents</h2>
              <span className="panel-meta">{`${plural(agents.length, "agent")} · from `}<span className="mono">aibom</span></span>
            </div>
            <StaleStrip at={res.at} failure={res.failure} />
            {agents.length === 0 ? (
              <div className="state"><p>No agent is listed.</p></div>
            ) : (
              <TableFrame label="Agents in the AI-BOM">
                <Table aria-label="Agents in the AI-BOM" className="tbl">
                  <TableHeader>
                    <Column isRowHeader id="name">Agent</Column>
                    <Column id="manifest">Manifest</Column>
                    <Column id="sponsor">Sponsor</Column>
                    <Column id="tools">Tools</Column>
                  </TableHeader>
                  <TableBody items={agents.map((a, i) => ({ a, id: `${i}-${a.name}` }))} dependencies={[res.stale, res.at]}>
                    {({ a, id }) => {
                      const href = agentHref(a.name);
                      return (
                        <Row id={id} textValue={safe(a.name)}>
                          <Cell>{href ? <Link href={href}><bdi className="mono">{safe(a.name)}</bdi></Link> : <span className="mono"><bdi>{safe(a.name)}</bdi></span>}</Cell>
                          <Cell>{manifestBadge(a)}</Cell>
                          <Cell>{a.sponsor ? <span className="cell-stack"><span>{safe(a.sponsor.name)}</span><K>{a.sponsor.user}</K></span> : na}</Cell>
                          <Cell>{Array.isArray(a.tools) ? (a.tools.length === 0 ? <span className="sub">None</span> : <span className="list-k">{a.tools.map((t) => (<K key={t}>{t}</K>))}</span>) : na}</Cell>
                        </Row>
                      );
                    }}
                  </TableBody>
                </Table>
              </TableFrame>
            )}
          </section>

          <section className="panel" aria-labelledby="bt-h">
            <div className="panel-head">
              <h2 id="bt-h">Tools</h2>
              <span className="panel-meta">{`${plural(tools.length, "tool")} named by manifests · from `}<span className="mono">aibom</span></span>
            </div>
            <StaleStrip at={res.at} failure={res.failure} />
            {tools.length === 0 ? (
              <div className="state"><p>No manifest names a tool.</p></div>
            ) : (
              <TableFrame label="Tools in the AI-BOM">
                <Table aria-label="Tools in the AI-BOM" className="tbl">
                  <TableHeader>
                    <Column isRowHeader id="tool">Tool</Column>
                    <Column id="agents">Agents that name it</Column>
                    <Column id="checks">Of them, manifest checks</Column>
                  </TableHeader>
                  <TableBody items={tools.map((t, i) => ({ t, id: `${i}-${t.name}` }))} dependencies={[res.stale, res.at]}>
                    {({ t, id }) => (
                      <Row id={id} textValue={safe(t.name)}>
                        <Cell><K>{t.name}</K></Cell>
                        <Cell>{Array.isArray(t.agents) ? <span className="list-k">{t.agents.map((n) => (<K key={n}>{n}</K>))}</span> : na}</Cell>
                        <Cell>{Array.isArray(t.agents_whose_manifest_checks) ? (t.agents_whose_manifest_checks.length === 0 ? <span className="sub">None</span> : <span className="list-k">{t.agents_whose_manifest_checks.map((n) => (<K key={n}>{n}</K>))}</span>) : na}</Cell>
                      </Row>
                    )}
                  </TableBody>
                </Table>
              </TableFrame>
            )}
          </section>

          <section className="panel" aria-labelledby="bg-h">
            <div className="panel-head">
              <h2 id="bg-h">Gateway</h2>
              <span className="panel-meta">from <span className="mono">aibom</span></span>
            </div>
            <StaleStrip at={res.at} failure={res.failure} />
            <dl className="ledger two">
              <dt>Gateway</dt>
              <dd className="v">{gw.on === true ? "On" : gw.on === false ? "Off" : na}</dd>
              <dt>Engine</dt>
              <dd className="v">{gw.engine?.kind ? <K>{gw.engine.kind}</K> : na}{gw.engine?.address ? <>{" at "}<span className="mono">{safe(gw.engine.address)}</span></> : null}</dd>
              <dt>Model signing</dt>
              <dd className="v"><WordBadge table={MANIFEST} value={gw.signing} /></dd>
              <dt>Meter</dt>
              <dd className="v">{gw.meter?.period ? safe(gw.meter.period) : na}</dd>
            </dl>
          </section>

          <section className="panel" aria-labelledby="bc-h">
            <div className="panel-head">
              <h2 id="bc-h">Console</h2>
              <span className="panel-meta">from <span className="mono">aibom</span></span>
            </div>
            <StaleStrip at={res.at} failure={res.failure} />
            <h3 className="pad">Held by the kernel</h3>
            <dl className="ledger two">
              <dt>On</dt>
              <dd className="v">{con.on === true ? "Yes" : con.on === false ? "No" : na}</dd>
              <dt>Settings version</dt>
              <dd className="v num">{typeof con.config_version === "number" ? con.config_version : na}</dd>
              <dt>Bind</dt>
              <dd className="v">{con.bind ? <span className="mono">{`${safe(con.bind.address)}:${safe(con.bind.port)}`}</span> : na}{con.bind?.interface ? <span className="sub">{` on ${safe(con.bind.interface)}`}</span> : null}</dd>
              <dt>Server certificate in the settings</dt>
              <dd className="v">{isDigest(con.server_certificate_sha256_in_settings) ? <Hash value={con.server_certificate_sha256_in_settings} what="SHA-256 of the server certificate in the settings" /> : held}</dd>
              <dt>Test login</dt>
              <dd className="v">{con.test_login ? (con.test_login.on ? <Badge tone="fail" shape="fail">On</Badge> : "Off") : na}</dd>
            </dl>
            <h3 className="pad">Reported by the console process; the kernel does not check these</h3>
            <ReportedNote reported={reported} />
            <dl className="ledger two">
              <dt>Reported at</dt>
              <dd className="v">{typeof reported.reported_at === "string" ? <Time iso={reported.reported_at} date /> : held}</dd>
              {REPORTED.filter((r) => reported[r.key] !== null && reported[r.key] !== undefined).map((r) => (
                <FactRow key={r.key} label={r.label} name={r.key} value={reported[r.key]} />
              ))}
            </dl>
            {REPORTED.some((r) => reported[r.key] === null || reported[r.key] === undefined) ? (
              <p className="sub pad">{`No value held for: ${REPORTED.filter((r) => reported[r.key] === null || reported[r.key] === undefined).map((r) => r.label).join(", ")}.`}</p>
            ) : null}
          </section>

          <Exports />

          <section className="panel" aria-labelledby="bj-h">
            <div className="panel-head">
              <h2 id="bj-h">The AI-BOM as JSON</h2>
              <span className="panel-meta">as returned</span>
            </div>
            <div className="pad">
              <Button className="disclose" aria-expanded={json} onPress={() => setJson((v) => !v)}>
                <span className={json ? "turn open" : "turn"}><Icon name="caret" /></span>
                <span>{json ? "Hide the JSON" : `View as JSON (${count(JSON.stringify(data).length)} characters)`}</span>
              </Button>
              {json ? <div className="tablewrap" role="region" aria-label="AI-BOM JSON text" tabIndex={0}><pre className="mono jsonview">{JSON.stringify(data, null, 2).split("\n").map((l) => safe(l)).join("\n")}</pre></div> : null}
            </div>
          </section>
        </>
      )}
    </>
  );
}

function FactRow({ label, name, value }: { label: string; name: string; value: unknown }) {
  return (
    <>
      <dt>{label}</dt>
      <dd className="v"><Reported name={label} value={value} /><span className="sr-only">{` (${name})`}</span></dd>
    </>
  );
}
