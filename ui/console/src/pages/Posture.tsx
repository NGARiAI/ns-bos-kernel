import { Fragment, useMemo, useState } from "react";
import { Button, Link, ToggleButton, ToggleButtonGroup, type Key } from "react-aria-components";
import { call, deviceNow, has, type Posture, type PostureCheck } from "../lib/api";
import { ago, parse, plural, safe, utcClock, utcTime } from "../lib/format";
import { auditHref, agentHref } from "../lib/links";
import { GROUPS, groupOf, limitFor } from "../lib/posture";
import { useResource } from "../lib/resource";
import { useSession } from "../lib/session";
import { Badge, StatusBadge, type CheckStatus } from "../components/Badge";
import { K } from "../components/Code";
import { Icon } from "../components/Icon";
import { StaleStrip, Unread } from "../components/States";

const RANK: Record<CheckStatus, number> = { fail: 0, unverified: 1, pass: 2, "not applicable": 3 };
const AREAS = [...GROUPS.map((g) => g.title), "Other"];
const LABEL: Record<CheckStatus, string> = { pass: "Pass", fail: "Fail", unverified: "Unverified", "not applicable": "Not applicable" };
const TONE: Record<CheckStatus, "pass" | "fail" | "caution" | "neutral"> = { pass: "pass", fail: "fail", unverified: "caution", "not applicable": "neutral" };

/** Checks that give unverified at best on this build: their note is open at first. */
const NEVER_PASS = new Set(["key_hardware_bound"]);

/** Where a person can look into a failing check, by the check's name. */
const LINKS: Record<string, { label: string; href: string | null }[]> = {
  runaway_trips: [{ label: "Release command on Overview", href: "/" }, { label: "Trip entries in the audit log", href: auditHref({ action: "runaway_tripped" }) }],
  audit_log: [{ label: "Verification on the audit log page", href: "/audit" }],
};

/** The left part of a check's note, built from the status, the run time and the
 *  environment the kernel gave, and the check's name. */
function why(c: PostureCheck, run: string): { title: string; text: string; links: { label: string; href: string }[] } {
  const links = (LINKS[c.name] ?? []).filter((l): l is { label: string; href: string } => l.href !== null);
  if (c.status === "fail") return { title: "Why it fails", text: `The run at ${run} UTC measured this check as fail; the reason is in the row above. It passes once the cause is cleared and posture runs again.`, links };
  if (c.status === "unverified") {
    return NEVER_PASS.has(c.name)
      ? { title: "Never a pass", text: "This check cannot pass on this build: unverified is the best it gives. Its reason is what the kernel read, which is evidence and not proof.", links }
      : { title: "Why it is unverified", text: `The run at ${run} UTC could not show a pass or a fail for this check. Unverified is not a pass.`, links };
  }
  if (c.status === "not applicable") return { title: "Why it does not apply", text: `The run at ${run} UTC marked this check not applicable. Environment ${c.environment ? safe(c.environment) : "none"}.`, links };
  return { title: "In this report", text: `Status pass in the run at ${run} UTC. Environment ${c.environment ? safe(c.environment) : "none"}.`, links };
}

/** "4 checks: 1 unverified, 3 pass", the statuses present in a group. */
function summary(checks: PostureCheck[]): string {
  const by = new Map<CheckStatus, number>();
  checks.forEach((c) => by.set(c.status, (by.get(c.status) ?? 0) + 1));
  const parts = (["fail", "unverified", "pass", "not applicable"] as CheckStatus[]).filter((s) => by.has(s)).map((s) => `${by.get(s)} ${s}`);
  return `${plural(checks.length, "check")}: ${parts.join(", ")}`;
}

export function PosturePage() {
  const session = useSession();
  const posture = useResource<Posture>("/api/posture", null);
  const [filter, setFilter] = useState<Set<Key>>(new Set());
  const [toggled, setToggled] = useState<Map<string, boolean>>(new Map());
  const [running, setRunning] = useState(false);
  const [note, setNote] = useState<string | null>(null);
  const p = posture.data;

  async function run() {
    setRunning(true);
    setNote(null);
    const out = await call("/api/posture/run", { method: "POST" });
    setRunning(false);
    if (!out.ok) setNote(out.reason === "rate" ? "Posture can run once a minute. Try again shortly." : `The kernel refused: ${out.reason}.`);
    else setNote("Posture run finished.");
    await posture.refresh();
  }

  const grouped = useMemo(() => {
    if (!has(p)) return [];
    const wanted = filter.size ? p.checks.filter((c) => filter.has(c.status)) : p.checks;
    const sorted = wanted
      .map((c, i) => ({ c, i, area: groupOf(c.name) }))
      .sort((a, b) => AREAS.indexOf(a.area) - AREAS.indexOf(b.area) || RANK[a.c.status] - RANK[b.c.status] || a.i - b.i);
    const out: { area: string; checks: PostureCheck[] }[] = [];
    sorted.forEach((r) => {
      const last = out[out.length - 1];
      if (last && last.area === r.area) last.checks.push(r.c);
      else out.push({ area: r.area, checks: [r.c] });
    });
    return out;
  }, [p, filter]);

  const generated = has(p) ? parse(p.generated_at) : null;
  const age = has(p) ? p.age_seconds : 0;
  const stale = has(p) ? p.stale || posture.stale : false;
  const at = generated ? utcClock(generated) : "";
  const runAt = generated ? utcTime(generated) : "";
  const isOpen = (c: PostureCheck) => toggled.get(c.name) ?? (c.status === "fail" || (c.status === "unverified" && NEVER_PASS.has(c.name)));
  const toggle = (c: PostureCheck) => setToggled((m) => new Map(m).set(c.name, !isOpen(c)));
  const notPassing = has(p) ? p.checks.filter((c) => c.status === "fail" || c.status === "unverified") : [];
  const env = has(p) ? p.environment : "";

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Posture</h1>
          {has(p) && generated ? (
            <p className="meta">
              {`A measurement of this store at ${utcTime(generated)} UTC, ${ago(age + (deviceNow() - (posture.at ?? deviceNow())) / 1000)}, in `}
              {env.startsWith("pid") ? <>{"the kernel's own environment ("}<span className="mono">{safe(env)}</span>{")"}</> : <>{"environment "}<span className="mono">{safe(env)}</span></>}
              {". It is not a finding against any standard."}
            </p>
          ) : (
            <p className="meta">What the kernel measures about this store now.</p>
          )}
        </div>
        <div className="head-act">
          {session.operator ? (
            <>
              <Button className="btn" isDisabled={running} onPress={run}><Icon name="refresh" />Run posture</Button>
              <span className="sub">At most once a minute</span>
            </>
          ) : (
            <span className="sub">An operator can run posture.</span>
          )}
          {note ? <span className="sub" role="status">{note}</span> : null}
        </div>
      </div>
      {p && !has(p) ? (
        <section className="panel" aria-label="No posture report">
          <div className="state">
            <p>No posture report since the kernel started.</p>
            <p className="k2">{session.operator ? "Run posture to build one." : "An operator can run one."}</p>
          </div>
        </section>
      ) : p ? (
        <>
          <div className="summary">
            <ToggleButtonGroup
              aria-label="Filter by status"
              selectionMode="multiple"
              selectedKeys={filter}
              onSelectionChange={(keys) => setFilter(new Set(keys))}
              className="togs"
            >
              {(["pass", "fail", "unverified", "not applicable"] as CheckStatus[]).map((s) => {
                const n = s === "pass" ? p.passed : s === "fail" ? p.failed : s === "unverified" ? p.unverified : p.not_applicable;
                return (
                  <ToggleButton key={s} id={s} className="tog">
                    {s === "pass" && stale ? <Badge quiet tone="neutral" shape="stale">{LABEL[s]}</Badge> : <Badge quiet tone={TONE[s]} shape={s}>{LABEL[s]}</Badge>}
                    <span className="n num">{n}</span>
                  </ToggleButton>
                );
              })}
            </ToggleButtonGroup>
            <p className="sum-names">
              {notPassing.length > 0 ? (
                <>
                  {"Not passing: "}
                  {notPassing.map((c, i) => (<span key={c.name}>{i > 0 ? ", " : ""}<K>{c.name}</K>{` (${c.status})`}</span>))}
                  {". "}
                </>
              ) : "Every check passes. "}
              {`${plural(p.checks.length, "check")}, ${filter.size ? "filtered" : "all shown"}.`}
            </p>
          </div>
          <section className="panel" aria-labelledby="chk-h">
            <div className="panel-head">
              <h2 id="chk-h">Checks</h2>
              <span className="panel-meta">from <span className="mono">posture</span>, grouped by area; within a group, checks that do not pass come first</span>
            </div>
            <StaleStrip at={posture.at} failure={posture.failure} />
            {p.stale ? <div className="strip" role="status">{`This report is ${Math.round(age / 60)} min old. Passes show the time they were measured.`}</div> : null}
            <table className="data posture" aria-label="Posture checks">
              <thead>
                <tr>
                  <th scope="col" className="c-s">Status</th>
                  <th scope="col" className="c-n">Check</th>
                  <th scope="col">Reason, as the kernel gives it</th>
                  <th scope="col" className="c-e">Environment</th>
                </tr>
              </thead>
              {grouped.length === 0 ? (
                <tbody><tr><td colSpan={4} className="state">No check has this status.</td></tr></tbody>
              ) : null}
              {grouped.map((g) => (
                <tbody key={g.area}>
                  <tr className="group" data-key={`g-${g.area}`}>
                    <th scope="colgroup" colSpan={4}>
                      <h3>{g.area}</h3>
                      <span className="gsum">{summary(g.checks)}</span>
                    </th>
                  </tr>
                  {g.checks.map((c) => {
                    const open = isOpen(c);
                    return (
                      <Fragment key={c.name}>
                        <tr data-key={c.name} className={open ? "open" : undefined}>
                          <td className="c-s"><StatusBadge status={c.status} stale={stale} at={at} /></td>
                          <th scope="row" className="c-n">
                            <Button className="rowdisc" aria-expanded={open} aria-controls={`x-${c.name}`} aria-label={`What a pass of ${c.name} does not show`} onPress={() => toggle(c)}>
                              <Icon name={open ? "chevron" : "caret"} />
                            </Button>
                            {c.name.startsWith("agent_manifest:") && agentHref(c.name.slice(15)) ? (
                              <Link className="mono" href={agentHref(c.name.slice(15)) as string}><bdi>{safe(c.name)}</bdi></Link>
                            ) : (
                              <span className="mono" title={safe(c.name)}><bdi>{safe(c.name)}</bdi></span>
                            )}
                          </th>
                          <td className="reason">{safe(c.reason)}</td>
                          <td className="env" data-label="Environment">{c.environment ? <span className="mono">{safe(c.environment)}</span> : <span className="sub">none</span>}</td>
                        </tr>
                        {open ? (
                          <tr className="expand" id={`x-${c.name}`}>
                            <td colSpan={4}>
                              <div className="xbox">
                                <div>
                                  <h4>{why(c, runAt).title}</h4>
                                  <p>{why(c, runAt).text}</p>
                                  {why(c, runAt).links.length ? (
                                    <p className="ev">
                                      {why(c, runAt).links.map((l, i) => (<span key={l.label}>{i > 0 ? <span className="sep" aria-hidden="true">{" · "}</span> : null}<Link href={l.href}>{l.label}</Link></span>))}
                                    </p>
                                  ) : null}
                                </div>
                                <div>
                                  <h4>What a pass does not show</h4>
                                  <p>{limitFor(c.name)}</p>
                                </div>
                              </div>
                            </td>
                          </tr>
                        ) : null}
                      </Fragment>
                    );
                  })}
                </tbody>
              ))}
            </table>
            <div className="panel-foot">A pass is a measurement of this store, not a finding against a requirement. Unverified is not a pass.</div>
          </section>
        </>
      ) : (
        <section className="panel"><Unread loading={posture.loading} failure={posture.failure} retryIn={posture.retryIn} /></section>
      )}
    </>
  );
}
