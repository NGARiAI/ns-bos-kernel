import { type ReactNode } from "react";
import { Button, Cell, Column, Row, Table, TableBody, TableHeader } from "react-aria-components";
import { deviceNow, type CaItem, type CrlItem, type HistoryItem, type SettingsView } from "../lib/api";
import { CRL_IMPORT, SETTING_EXAMPLES, TEST_LOGIN_OFF, settingDraft, settingFlow, type SettingKind, type SettingsCommand } from "../lib/commands";
import { count, duration, parse, plural, safe, utcDate, utcTime } from "../lib/format";
import { isDigest } from "../lib/links";
import { useResource } from "../lib/resource";
import { Badge } from "../components/Badge";
import { CliBlock, type Command } from "../components/CliBlock";
import { K } from "../components/Code";
import { HashFull, Hash } from "../components/Hash";
import { Icon } from "../components/Icon";
import { StaleStrip, Unread } from "../components/States";
import { TableFrame } from "../components/Table";
import { Time } from "../components/Time";

const na = <span className="na">Not available</span>;
/** A revocation list with fewer hours left than this is marked. */
const CRL_WARN_HOURS = 48;

function Text({ value }: { value: string }) {
  return <div className="textblock" role="region" aria-label="Text as set" tabIndex={0}>{value.split("\n").map((l) => safe(l)).join("\n")}</div>;
}

function crlHoursLeft(c: CrlItem, limitHours: number, now: number): number | null {
  const next = parse(c.next_update);
  const start = parse(c.this_update);
  if (!next || !start) return null;
  const end = Math.min(next.getTime(), start.getTime() + limitHours * 3600000);
  return Math.max(0, (end - now) / 3600000);
}

function Section({ id, title, version, children }: { id: string; title: string; version: string; children: ReactNode }) {
  return (
    <section className="panel" aria-labelledby={id}>
      <div className="panel-head">
        <h2 id={id}>{title}</h2>
        <span className="panel-meta">{version}</span>
      </div>
      {children}
    </section>
  );
}

const KINDS: SettingKind[] = ["access", "session", "trust", "roles"];
const KIND_WORDS: Record<SettingKind, string> = {
  access: "Access: the console on or off, the bind, the allowed networks, the server certificate. Examples of PATH=JSON, written as the shell must receive them:",
  session: "Session and banner: the limits, TLS 1.2 for RSA cards, the banner and the marking. Examples:",
  trust: "Trust: the age limit of a revocation list, the authorities and a list reset. Examples:",
  roles: "Roles: the console roles of one user, a list. Replace USER in the path. Example:",
};

export function SettingsPage() {
  const res = useResource<SettingsView>("/api/settings", 30);
  const data = res.data;
  const now = deviceNow();
  const asOf = res.at ? `${utcTime(new Date(res.at))} UTC` : null;
  const s = data?.settings;
  const history: HistoryItem[] = data && Array.isArray(data.history) ? data.history : [];
  const current = data ? history.find((h) => h.version === data.version) ?? null : null;
  const version = data && typeof data.version === "number" ? `Version ${data.version}` : "Version not available";
  const inForce = data && typeof data.version === "number" ? `In force: version ${data.version}` : "In force: version not available";
  const roles = s && s.roles && typeof s.roles === "object" ? Object.entries(s.roles).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)) : [];
  const cas: CaItem[] = data && Array.isArray(data.cas) ? data.cas : [];
  const crls: CrlItem[] = data && Array.isArray(data.crls) ? data.crls : [];
  const limit = s && typeof s.crl_max_age_hours === "number" ? s.crl_max_age_hours : null;

  const shown: SettingsCommand[] = [];
  const hints: ReactNode[] = [];
  const note = (c: SettingsCommand, extra?: ReactNode) => (
    <>
      {c.role}
      {extra}
    </>
  );
  for (const kind of KINDS) {
    const draft = settingDraft(kind);
    if (!draft) continue;
    shown.push(draft);
    hints.push(
      note(
        draft,
        <>
          {" "}{KIND_WORDS[kind]}
          {SETTING_EXAMPLES[kind].map((e) => (<span key={e} className="hint-line"><code className="k">{e}</code></span>))}
        </>,
      ),
    );
  }
  for (const c of settingFlow()) {
    shown.push(c);
    hints.push(note(c));
  }
  shown.push(CRL_IMPORT);
  hints.push(note(CRL_IMPORT));
  if (s?.test_login === true) {
    shown.push(TEST_LOGIN_OFF);
    hints.push(note(TEST_LOGIN_OFF));
  }
  const commands: Command[] = shown.map((c) => ({ text: c.text, copy: c.copy, placeholder: c.placeholder, placeholders: c.placeholders, label: c.label }));

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Settings</h1>
          <p className="meta">{asOf ? `As of ${asOf} by the device clock. Refreshes every 30 s. Nothing here changes in the browser.` : "How this console is set up, by which signed version, and when revocation data goes stale."}</p>
        </div>
        <div className="head-act">
          <Button className="btn quiet" onPress={() => { void res.refresh(); }}><Icon name="refresh" />Refresh</Button>
        </div>
      </div>
      {!data || !s ? (
        <section className="panel"><Unread loading={res.loading} failure={res.failure} retryIn={res.retryIn} /></section>
      ) : (
        <>
          <section className="panel" aria-labelledby="ver-h">
            <div className="panel-head">
              <h2 id="ver-h">Version in force</h2>
              <span className="panel-meta">from <span className="mono">settings</span></span>
            </div>
            <StaleStrip at={res.at} failure={res.failure} />
            <p className="pad">
              {version}
              {current?.change ? <>{", change "}<K>{current.change}</K></> : null}
              {current ? (Array.isArray(current.signers) && current.signers.length > 0 ? <>{", signed by "}<span className="list-k">{current.signers.map((u, i) => (u ? <K key={i}>{u}</K> : <span key={i} className="sub">a signer not named</span>))}</span></> : ", no signer recorded") : ", no history entry for this version"}
              {current?.applied_at ? <>{", applied "}<Time iso={current.applied_at} date /></> : null}
              {"."}
            </p>
          </section>

          <Section id="acc-h" title="Access" version={inForce}>
            <dl className="ledger two">
              <dt>Console</dt>
              <dd className="v">{s.enabled === true ? "On" : s.enabled === false ? "Off" : na}</dd>
              <dt>Bind</dt>
              <dd className="v">{s.bind ? <><span className="mono">{`${safe(s.bind.address)}:${safe(s.bind.port)}`}</span>{s.bind.interface ? <span className="sub">{` on ${safe(s.bind.interface)}`}</span> : null}</> : na}</dd>
              <dt>Allowed networks</dt>
              <dd className="v">{Array.isArray(s.allow) ? (s.allow.length === 0 ? <span className="sub">None listed</span> : <span className="list-k">{s.allow.map((n) => (<K key={n}>{n}</K>))}</span>) : na}</dd>
            </dl>
          </Section>

          <Section id="ses-h" title="Session" version={inForce}>
            <dl className="ledger two">
              <dt>Idle limit</dt>
              <dd className="v num">{typeof s.session?.idle_seconds === "number" ? duration(s.session.idle_seconds) : "Not available"}</dd>
              <dt>Warning before it</dt>
              <dd className="v num">{typeof s.session?.warning_seconds === "number" ? duration(s.session.warning_seconds) : "Not available"}</dd>
              <dt>Lifetime</dt>
              <dd className="v num">{typeof s.session?.lifetime_seconds === "number" ? duration(s.session.lifetime_seconds) : "Not available"}</dd>
              <dt>Sessions per operator</dt>
              <dd className="v num">{typeof s.session?.max_per_operator === "number" ? count(s.session.max_per_operator) : "Not available"}</dd>
              <dt>Sessions in all</dt>
              <dd className="v num">{typeof s.session?.max_total === "number" ? count(s.session.max_total) : "Not available"}</dd>
              <dt>TLS 1.2 for RSA cards</dt>
              <dd className="v">
                {s.session?.tls12_for_rsa_cards === true ? <Badge tone="caution" shape="unverified">On</Badge> : s.session?.tls12_for_rsa_cards === false ? "Off" : na}
                {s.session?.tls12_for_rsa_cards === true ? <p className="sub">While this is on, a card with an RSA key may connect over TLS 1.2, and a resumed TLS 1.2 connection carries no new card check.</p> : null}
              </dd>
            </dl>
          </Section>

          <Section id="ban-h" title="Banner and marking" version={inForce}>
            <h3 className="pad">Banner</h3>
            {typeof s.banner === "string" ? <Text value={s.banner} /> : <p className="pad">{na}</p>}
            <dl className="ledger two">
              <dt>Marking</dt>
              <dd className="v">{typeof s.marking === "string" && s.marking !== "" ? <span className="mono">{safe(s.marking)}</span> : <span className="sub">None set</span>}</dd>
            </dl>
          </Section>

          <Section id="crt-h" title="Server certificate" version={inForce}>
            <div className="pad">
              {isDigest(s.server_cert_sha256) ? <HashFull value={s.server_cert_sha256} label="SHA-256 in the settings" copy="SHA-256 of the server certificate in the settings" /> : <span className="sub">No server certificate is named in the settings.</span>}
            </div>
          </Section>

          <Section id="rol-h" title="Roles" version={inForce}>
            {roles.length === 0 ? (
              <div className="state"><p>No user holds a console role.</p></div>
            ) : (
              <TableFrame label="Console roles">
                <Table aria-label="Console roles" className="tbl">
                  <TableHeader>
                    <Column isRowHeader id="user">User</Column>
                    <Column id="roles">Console roles</Column>
                  </TableHeader>
                  <TableBody items={roles.map(([user, r]) => ({ user, r, id: user }))} dependencies={[res.stale, res.at]}>
                    {({ user, r, id }) => (
                      <Row id={id} textValue={safe(user)}>
                        <Cell><K>{user}</K></Cell>
                        <Cell>{Array.isArray(r) && r.length > 0 ? <span className="list-k">{r.map((x) => (<K key={x}>{x}</K>))}</span> : <span className="sub">None</span>}</Cell>
                      </Row>
                    )}
                  </TableBody>
                </Table>
              </TableFrame>
            )}
          </Section>

          <Section id="cas-h" title="Trust: certificate authorities" version={inForce}>
            {cas.length === 0 ? (
              <div className="state"><p>No certificate authority is held.</p></div>
            ) : (
              <TableFrame label="Certificate authorities">
                <Table aria-label="Certificate authorities" className="tbl">
                  <TableHeader>
                    <Column isRowHeader id="subject">Subject</Column>
                    <Column id="on">In the settings</Column>
                    <Column id="end">Ends</Column>
                    <Column id="sha">SHA-256</Column>
                  </TableHeader>
                  <TableBody items={cas.map((c, i) => ({ c, id: `${i}-${c.sha256}` }))} dependencies={[res.stale, res.at]}>
                    {({ c, id }) => {
                      const ends = parse(c.not_after);
                      const over = ends !== null && ends.getTime() < now;
                      return (
                        <Row id={id} textValue={safe(c.subject)}>
                          <Cell><span className="wrapcell"><bdi>{safe(c.subject)}</bdi></span></Cell>
                          <Cell>{c.trusted === true ? "Enabled" : c.trusted === false ? <span className="sub">Held, not enabled</span> : na}</Cell>
                          <Cell>
                            <span className="cell-stack">
                              {ends ? <span className="num">{utcDate(ends)}</span> : na}
                              {over ? <Badge tone="fail" shape="fail">Past its end date</Badge> : null}
                            </span>
                          </Cell>
                          <Cell>{isDigest(c.sha256) ? <Hash value={c.sha256} what="SHA-256 of the certificate authority" /> : <span className="mono">{safe(c.sha256)}</span>}</Cell>
                        </Row>
                      );
                    }}
                  </TableBody>
                </Table>
              </TableFrame>
            )}
          </Section>

          <Section id="crl-h" title="Trust: revocation lists" version={inForce}>
            <p className="sub pad">{limit !== null ? `A list is fresh for at most ${plural(limit, "hour")} after its issue, and not past its own next update.` : "The age limit is not available."}</p>
            {crls.length === 0 ? (
              <div className="state">
                <p>No revocation list is held.</p>
                <p className="k2">An admin imports one at the CLI with <code className="k">ns-bos console crl import FILE</code>.</p>
              </div>
            ) : (
              <TableFrame label="Revocation lists">
                <Table aria-label="Revocation lists" className="tbl">
                  <TableHeader>
                    <Column isRowHeader id="issuer">Issuer</Column>
                    <Column id="left">Hours left</Column>
                    <Column id="this">Issued</Column>
                    <Column id="next">Next update</Column>
                    <Column id="number">Number</Column>
                    <Column id="revoked">Revoked</Column>
                  </TableHeader>
                  <TableBody items={crls.map((c, i) => ({ c, id: `${i}-${c.issuer}` }))} dependencies={[res.stale, res.at]}>
                    {({ c, id }) => {
                      const left = limit !== null ? crlHoursLeft(c, limit, now) : null;
                      return (
                        <Row id={id} textValue={safe(c.issuer)}>
                          <Cell>{isDigest(c.issuer) ? <Hash value={c.issuer} what="SHA-256 of the issuing authority" /> : <span className="mono">{safe(c.issuer)}</span>}</Cell>
                          <Cell>
                            <span className="cell-stack">
                              {c.fresh === false ? <Badge tone="fail" shape="fail">Not fresh</Badge> : left !== null && left < CRL_WARN_HOURS ? <Badge tone="caution" shape="unverified">Under 48 hours left</Badge> : null}
                              <span className="num">{left !== null ? (c.fresh === false ? "0 h" : `${Math.floor(left)} h`) : "Not available"}</span>
                            </span>
                          </Cell>
                          <Cell><Time iso={c.this_update} date /></Cell>
                          <Cell>{c.next_update ? <Time iso={c.next_update} date /> : <span className="sub">None given</span>}</Cell>
                          <Cell><span className="num">{typeof c.number === "number" ? count(c.number) : "Not available"}</span></Cell>
                          <Cell><span className="num">{typeof c.revoked === "number" ? count(c.revoked) : "Not available"}</span></Cell>
                        </Row>
                      );
                    }}
                  </TableBody>
                </Table>
              </TableFrame>
            )}
          </Section>

          <Section id="tst-h" title="Test login" version={inForce}>
            <dl className="ledger two">
              <dt>Test login</dt>
              <dd className="v">
                {s.test_login === true ? <Badge tone="fail" shape="fail">On</Badge> : s.test_login === false ? "Off" : na}
                {s.test_login === true ? <p className="sub">An operator may sign in with a PIN alone. The session is read-only and shows a band on every page.</p> : null}
              </dd>
            </dl>
          </Section>

          <section className="panel" aria-labelledby="his-h">
            <div className="panel-head">
              <h2 id="his-h">History</h2>
              <span className="panel-meta">{`${plural(history.length, "version")} applied · from `}<span className="mono">settings</span></span>
            </div>
            <StaleStrip at={res.at} failure={res.failure} />
            {history.length === 0 ? (
              <div className="state"><p>No applied version is recorded in the audit log.</p></div>
            ) : (
              <TableFrame label="Settings history">
                <Table aria-label="Settings history" className="tbl">
                  <TableHeader>
                    <Column isRowHeader id="version">Version</Column>
                    <Column id="change">Change</Column>
                    <Column id="signers">Signed by</Column>
                    <Column id="applied">Applied</Column>
                    <Column id="confirmed">Confirmed</Column>
                  </TableHeader>
                  <TableBody items={[...history].reverse().map((h, i) => ({ h, id: `${i}-${h.change}` }))} dependencies={[res.stale, res.at]}>
                    {({ h, id }) => (
                      <Row id={id} textValue={`Version ${safe(h.version)}`}>
                        <Cell><span className="num">{typeof h.version === "number" ? h.version : "Not available"}</span></Cell>
                        <Cell>{h.change ? <K>{h.change}</K> : na}</Cell>
                        <Cell>{Array.isArray(h.signers) && h.signers.length > 0 ? <span className="list-k">{h.signers.map((u, i) => (u ? <K key={i}>{u}</K> : <span key={i} className="sub">not named</span>))}</span> : <span className="sub">None recorded</span>}</Cell>
                        <Cell><Time iso={h.applied_at} date /></Cell>
                        <Cell>{h.confirmed_at ? <Time iso={h.confirmed_at} date /> : <span className="sub">No confirmation</span>}</Cell>
                      </Row>
                    )}
                  </TableBody>
                </Table>
              </TableFrame>
            )}
          </section>

          <CliBlock
            role="Each command names who runs it"
            intro="Settings change only by a signed request at the CLI: draft the change, sign it, and have a second person sign where the kernel needs one."
            commands={commands}
            hints={hints}
            outro="This page only reads. No button on it changes a setting."
          />
        </>
      )}
    </>
  );
}
