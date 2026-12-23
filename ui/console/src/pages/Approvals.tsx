import { useEffect, useRef, useState, type ReactNode } from "react";
import { Button, Link } from "react-aria-components";
import { call, deviceNow, type AgentRequest, type Approvals, type ChangeIds, type PendingChange, type Trip } from "../lib/api";
import { LIMIT_UNITS, MALFORMED_CHANGE, MALFORMED_REQUEST, MALFORMED_TRIP, changeCommands, confirmCommand, requestCommands, tripCommands } from "../lib/commands";
import { count as fmt, parse, plural, safe, utcClock, utcDate, utcTime } from "../lib/format";
import { agentHref, auditHref } from "../lib/links";
import { useResource } from "../lib/resource";
import { useSession } from "../lib/session";
import { Badge } from "../components/Badge";
import { CliBlock } from "../components/CliBlock";
import { K } from "../components/Code";
import { CopyButton, HashFull } from "../components/Hash";
import { Icon } from "../components/Icon";
import { StaleStrip, Unread, refusalText } from "../components/States";
import { TableFrame } from "../components/Table";
import { Time } from "../components/Time";
import { useOverview } from "../Shell";

const na = <span className="na">Not available</span>;
const isErr = (v: unknown): v is { error: string } => typeof v === "object" && v !== null && !Array.isArray(v) && "error" in v;
const OPEN_BELOW = 6;
/** How long a shown confirm code stays on the page. */
const CODE_SECONDS = 60;

function AgentCell({ name }: { name: string }) {
  const href = agentHref(name);
  return href ? <Link href={href}><bdi className="mono">{safe(name)}</bdi></Link> : <span className="mono"><bdi>{safe(name)}</bdi></span>;
}

/** The disclosure button that opens a row's commands. */
function Disclose({ id, open, label, onPress }: { id: string; open: boolean; label: string; onPress: () => void }) {
  return (
    <Button className="rowdisc" aria-expanded={open} aria-controls={id} aria-label={label} onPress={onPress}>
      <Icon name={open ? "chevron" : "caret"} />
    </Button>
  );
}

function useOpen(rows: number) {
  const [toggled, setToggled] = useState<Map<string, boolean>>(new Map());
  const isOpen = (key: string) => toggled.get(key) ?? rows < OPEN_BELOW;
  const toggle = (key: string) => setToggled((m) => new Map(m).set(key, !isOpen(key)));
  return { isOpen, toggle };
}

function Section({ id, title, meta, children }: { id: string; title: string; meta?: ReactNode; children: ReactNode }) {
  return (
    <section className="panel" aria-labelledby={`${id}-h`}>
      <div className="panel-head">
        <h2 id={`${id}-h`}>{title}</h2>
        {meta ? <span className="panel-meta">{meta}</span> : null}
      </div>
      {children}
    </section>
  );
}

function Trips({ trips, now }: { trips: Trip[]; now: number }) {
  const { isOpen, toggle } = useOpen(trips.length);
  return (
    <TableFrame label="Open runaway trips">
      <table className="data lim" aria-label="Open runaway trips">
        <thead>
          <tr><th scope="col">Agent</th><th scope="col">Reason</th><th scope="col">Ceiling</th><th scope="col">Held since</th><th scope="col">Trip</th></tr>
        </thead>
        {trips.map((t, i) => {
          const key = `trip-${i}`;
          const open = isOpen(key);
          const built = tripCommands(t);
          const at = parse(t.since);
          const win = at ? { since: new Date(at.getTime() - 30000), until: new Date(at.getTime() + 30000) } : null;
          const near = win ? auditHref({ action: "runaway_tripped", ...win }) : null;
          return (
            <tbody key={key}>
              <tr className={open ? "open" : undefined}>
                <th scope="row">
                  <Disclose id={`x-${key}`} open={open} label={`The command that releases the trip of ${safe(t.agent)}`} onPress={() => toggle(key)} />
                  <AgentCell name={t.agent} />
                </th>
                <td>{t.reason ? <Badge tone="fail" shape="paused">{`Paused, ${safe(t.reason)}`}</Badge> : na}</td>
                <td className="num">
                  {t.limit && t.count !== null ? <><K>{t.limit}</K>{` ${fmt(t.count)} of ${fmt(t.value ?? 0)}`}</> : na}
                </td>
                <td><Time iso={t.since} now={now} date /></td>
                <td>{t.trip ? <K>{t.trip}</K> : <span className="sub">None recorded</span>}</td>
              </tr>
              {open ? (
                <tr className="expand" id={`x-${key}`}>
                  <td colSpan={5}>
<div className="xin">
                    <p className="ev">
                      {t.limit && Object.hasOwn(LIMIT_UNITS, t.limit) && t.count !== null ? `${fmt(t.count)} of ${fmt(t.value ?? 0)} ${LIMIT_UNITS[t.limit]}` : "The kernel gives no count for this trip"}
                      {t.task ? <>{" in task "}<K>{t.task}</K></> : null}
                      {". "}
                      {near ? <Link href={near}>{`Audit entries near ${utcTime(at as Date)} UTC`}</Link> : null}
                    </p>
                    {built ? (
                      <CliBlock
                        role={<>needs the <span className="mono">sponsor</span> role and your card</>}
                        intro={built.extends ? "At the device, to resume the held task with a higher ceiling:" : "At the device, to resume the held task:"}
                        commands={[{ text: built.release, placeholder: built.extends ? "N" : undefined, label: `Copy the resume command for ${safe(t.agent)}` }, { text: built.end, label: `Copy the end command for ${safe(t.agent)}` }]}
                        hints={[built.extends ? <><var className="ph">N</var>{` is yours to choose, at most ${fmt(t.value ?? 0)}. To end the held task instead, any named operator:`}</> : "To end the held task instead, any named operator:"]}
                        outro={<>The CLI asks you to type the agent&apos;s name, then your PIN once, and records <code className="k">runaway_released</code>. The console cannot release a trip.</>}
                      />
                    ) : t.trip ? (
                      <p className="ev">{MALFORMED_TRIP}</p>
                    ) : (
                      <p className="ev">No trip id is recorded for this pause, so no command releases it from here.</p>
                    )}
</div>
                  </td>
                </tr>
              ) : null}
            </tbody>
          );
        })}
      </table>
    </TableFrame>
  );
}

function Requests({ requests, now }: { requests: AgentRequest[]; now: number }) {
  const { isOpen, toggle } = useOpen(requests.length);
  return (
    <TableFrame label="Agent requests">
      <table className="data lim" aria-label="Agent requests">
        <thead>
          <tr><th scope="col">Agent</th><th scope="col">List</th><th scope="col">Target</th><th scope="col">Requested</th><th scope="col">Request</th></tr>
        </thead>
        {requests.map((r, i) => {
          const key = `req-${i}`;
          const open = isOpen(key);
          const built = requestCommands(r);
          return (
            <tbody key={key}>
              <tr className={open ? "open" : undefined}>
                <th scope="row">
                  <Disclose id={`x-${key}`} open={open} label={`The commands that decide the request of ${safe(r.agent)}`} onPress={() => toggle(key)} />
                  <AgentCell name={r.agent} />
                </th>
                <td><K>{r.list}</K></td>
                <td><K>{r.target}</K></td>
                <td><Time iso={r.requested_at} now={now} date /></td>
                <td><K>{r.id}</K></td>
              </tr>
              {open ? (
                <tr className="expand" id={`x-${key}`}>
                  <td colSpan={5}>
<div className="xin">
                    {built ? (
                      <CliBlock
                        role={<>needs the <span className="mono">sponsor</span> role and your card</>}
                        intro="At the device, with your card:"
                        commands={[{ text: built.approve, label: `Copy the approve command for ${safe(r.agent)}` }, { text: built.deny, label: `Copy the deny command for ${safe(r.agent)}` }]}
                        outro="An approval lets the agent make that one call again. The console cannot decide a request."
                      />
                    ) : (
                      <p className="ev">{MALFORMED_REQUEST}</p>
                    )}
</div>
                  </td>
                </tr>
              ) : null}
            </tbody>
          );
        })}
      </table>
    </TableFrame>
  );
}

function Signatures({ change }: { change: PendingChange }) {
  const list = change.signatures;
  if (!list) return <p className="ev">{change.unread?.signatures ? <>{"The kernel could not judge the signatures: "}<K>{change.unread.signatures}</K>{"."}</> : "No signature file is listed."}</p>;
  if (list.length === 0) return <p className="ev">No requester or approver signature is filed yet.</p>;
  return (
    <ul className="sigs">
      {list.map((s, i) => (
        <li key={i}>
          <K>{s.role}</K>{" "}<K>{s.user}</K>{" "}
          {s.signature_verifies ? <Badge tone="pass" shape="pass">Verifies</Badge> : <Badge tone="fail" shape="fail">Does not verify</Badge>}
          {s.reason ? <>{" "}<K>{s.reason}</K></> : null}
        </li>
      ))}
    </ul>
  );
}

function Changes({ changes }: { changes: PendingChange[] }) {
  const { isOpen, toggle } = useOpen(changes.length);
  return (
    <TableFrame label="Pending change requests">
      <table className="data lim" aria-label="Pending change requests">
        <thead>
          <tr><th scope="col">Change</th><th scope="col">Class</th><th scope="col">Expires</th><th scope="col">Signatures</th></tr>
        </thead>
        {changes.map((c, i) => {
          const key = `chg-${i}`;
          const open = isOpen(key);
          const built = changeCommands(c);
          const read = c.change_sha256 !== null;
          const verified = (c.signatures ?? []).filter((s) => s.signature_verifies).length;
          return (
            <tbody key={key}>
              <tr className={open ? "open" : undefined}>
                <th scope="row">
                  <Disclose id={`x-${key}`} open={open} label={`The commands that sign change ${safe(c.id)}`} onPress={() => toggle(key)} />
                  <K>{c.id}</K>
                </th>
                <td>{c.class ? <K>{c.class}</K> : read ? na : <span className="sub">Not read</span>}</td>
                <td>{c.expires_at ? <Time iso={c.expires_at} date /> : na}</td>
                <td className="num">
                  {c.signatures ? `${plural(c.signatures.length, "signature")}, ${verified} verify` : read ? "Not judged" : <span className="sub">Not read</span>}
                </td>
              </tr>
              {open ? (
                <tr className="expand" id={`x-${key}`}>
                  <td colSpan={4}>
<div className="xin">
                    {read ? (
                      <>
                        <div className="xbox">
                          <div>
                            <h4>Requester&apos;s words, as the CLI prints them</h4>
                            <p className="mono wrap">{safe(c.summary_ascii)}</p>
                            {c.derived ? (
                              <p className="ev">
                                {`The kernel derives: ${c.derived.dangerous ? "dangerous" : "not dangerous"}, ${c.derived.approvals > 0 ? "a second person approves" : "no second person"}, ${c.derived.reduces_exposure ? "reduces exposure" : "does not reduce exposure"}.`}
                              </p>
                            ) : null}
                          </div>
                          <div>
                            <h4>Signatures filed</h4>
                            <Signatures change={c} />
                            <p className="ev">A signature that verifies names this digest and checks against the operator&apos;s pinned certificate. It is not a statement that the change will apply: the kernel checks the rest when it applies it.</p>
                          </div>
                        </div>
                        {built ? (
                          <>
                            {built.sign ? (
                              <CliBlock
                                role={<>{built.sign.role ? <>needs the <span className="mono">{built.sign.role}</span> role</> : "needs the role this class of change names"}{", from the drafter's person, and your card"}</>}
                                intro="At the device, as the person who drafted the change:"
                                commands={[{ text: built.sign.text, label: `Copy the sign command for change ${safe(c.id)}` }]}
                                extra={<DigestHint digest={built.digest} />}
                              />
                            ) : null}
                            {built.approve ? (
                              <CliBlock
                                role={<>needs the <span className="mono">console-approver</span> role, from a person other than the drafter, and your card; for a first grant, the admin the request names as its second signer</>}
                                intro="At the device, as the second person:"
                                commands={[{ text: built.approve, label: `Copy the approve command for change ${safe(c.id)}` }]}
                                extra={<DigestHint digest={built.digest} />}
                              />
                            ) : null}
                            {built.none ? <p className="ev pad">{built.none}</p> : null}
                          </>
                        ) : (
                          <p className="ev">{MALFORMED_CHANGE}</p>
                        )}
                      </>
                    ) : (
                      <UnreadChange reason={c.unread?.change_sha256} />
                    )}
</div>
                  </td>
                </tr>
              ) : null}
            </tbody>
          );
        })}
      </table>
    </TableFrame>
  );
}

function DigestHint({ digest }: { digest: string }) {
  return (
    <>
      <p className="hint">{"Before it asks for your PIN, the CLI prints a last line that reads "}<code className="k">digest:</code>{" and this value. It must match:"}</p>
      <HashFull value={digest} label="SHA-256 of the change request" copy="SHA-256 of the change request" />
    </>
  );
}

/** What the kernel says in words for a request it will not take a signature on: the
 *  states a request passes through, as the command line's own checks name them. */
const REQUEST_STATES: Readonly<Record<string, string>> = {
  consumed: "The request was used or withdrawn.",
  withdrawn: "The request was withdrawn.",
  held: "The console is held while a revert waits for its audit entry.",
  expired: "The request has expired.",
  node: "The request is for another node.",
  stale: "The request starts from another version of the settings.",
  understated: "The request declares less danger than the kernel derives.",
  preview: "The preview the kernel recomputes differs from the request's.",
  timer: "The declared confirm timer is outside the range of its class.",
  ops: "The operations do not apply to the settings in force.",
};

function UnreadChange({ reason }: { reason: string | undefined }) {
  if (reason && Object.hasOwn(REQUEST_STATES, reason)) {
    return (
      <p className="ev">
        {"The kernel will not take a signature on this request. "}{REQUEST_STATES[reason]}{" Reason "}<K>{reason}</K>{". "}
        <code className="k">ns-bos changes list</code>{" shows where it stands."}
      </p>
    );
  }
  return (
    <p className="ev">
      {"The kernel could not read this request"}
      {reason ? <>{": "}<K>{reason}</K></> : ""}
      {". "}{MALFORMED_CHANGE}
    </p>
  );
}

function IdList({ ids }: { ids: string[] | undefined }) {
  if (!ids || ids.length === 0) return <span className="sub">None</span>;
  return (
    <span className="list-k">
      {ids.slice(0, 8).map((x) => (<K key={x}>{x}</K>))}
      {ids.length > 8 ? <span className="sub">{`+ ${ids.length - 8} more`}</span> : null}
    </span>
  );
}

type Shown = { code: string; until: string };

/** The button that asks the kernel for the confirm code of the change pending
 *  confirm, and the code once it comes. The code is held in this component's
 *  memory only: it is dropped after a minute, when the window loses focus and
 *  when the page is left. It is never put in an address or stored. */
function ConfirmCode({ change, command }: { change: string; command: string }) {
  const [shown, setShown] = useState<Shown | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => { alive.current = false; };
  }, []);

  useEffect(() => {
    if (!shown) return;
    const hide = () => setShown(null);
    const timer = window.setTimeout(hide, CODE_SECONDS * 1000);
    const hidden = () => { if (document.hidden) hide(); };
    window.addEventListener("blur", hide);
    document.addEventListener("visibilitychange", hidden);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener("blur", hide);
      document.removeEventListener("visibilitychange", hidden);
    };
  }, [shown]);

  async function show() {
    setBusy(true);
    setNote(null);
    const out = await call<{ change: string; code: string; confirm_until: string }>(`/api/changes/${change}/confirm-code`);
    setBusy(false);
    if (!alive.current) return;
    if (out.ok && (document.hidden || !document.hasFocus())) {
      setNote("The window lost focus before the code arrived, so it is not shown. Show it again.");
    } else if (out.ok && typeof out.result.code === "string") {
      setShown({ code: out.result.code, until: out.result.confirm_until });
    } else if (!out.ok) {
      setShown(null);
      setNote(out.reason === "role" ? "Only the requester of this change, or an approver who has signed it, is shown the code, and only on a card session." : out.reason === "not pending" ? "That change is not pending confirm now." : refusalText(out, null));
    }
  }

  return (
    <div className="confirm">
      {shown ? (
        <>
          <p className="hint">{`Type this code at the CLI. It is hidden after ${CODE_SECONDS} s or when this window loses focus. Copying it puts it on the system clipboard, where it stays until the clipboard changes.`}</p>
          <p className="code-line">
            <span className="sr-only">Confirm code: </span><code className="confirm-code">{safe(shown.code)}</code>
            <CopyButton text={shown.code} label="Copy the confirm code" />
          </p>
          <p className="hint">{"The change reverts at "}<Time iso={shown.until} date />{" unless it is confirmed. Run "}<code className="k">{command}</code>{". Showing the code confirms nothing."}</p>
          <Button className="btn" onPress={() => setShown(null)}>Hide the code</Button>
        </>
      ) : (
        <Button className="btn" isDisabled={busy} onPress={show}>Show confirm code</Button>
      )}
      {note ? <p className="hint" role="status">{note}</p> : null}
    </div>
  );
}

export function ApprovalsPage() {
  const session = useSession();
  const res = useResource<Approvals>("/api/approvals", 15);
  const overview = useOverview();
  const data = res.data;
  // The change pending confirm comes from the shell's overview, which reads again every 15 s: read it now.
  const refreshOverview = overview.refresh;
  useEffect(() => { void refreshOverview(); }, [refreshOverview]);
  const now = deviceNow();
  const asOf = res.at ? `${utcTime(new Date(res.at))} UTC` : null;

  const trips = data && Array.isArray(data.trips) ? data.trips : null;
  const requests = data && Array.isArray(data.requests) ? data.requests : null;
  const pending = data && Array.isArray(data.pending_changes) ? data.pending_changes : null;
  const closed = data && data.changes && !isErr(data.changes) ? (data.changes as ChangeIds) : null;
  const pendingIds = closed?.pending ?? [];
  const waiting = (trips?.length ?? 0) + (requests?.length ?? 0) + (pending?.length ?? pendingIds.length);
  const confirm = overview.data?.pending_confirm ?? null;
  const confirmText = confirm ? confirmCommand(confirm.change) : null;
  const canShow = !session.test && (session.roles.includes("console-operator") || session.roles.includes("console-approver"));
  const omitted = data && typeof data.pending_omitted === "number" && data.pending_omitted > 0 ? data.pending_omitted : 0;
  const when = (iso: string) => { const d = parse(iso); return d ? `${utcDate(d)} ${utcClock(d)} UTC` : "an unknown time"; };

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Approvals</h1>
          <p className="meta">{asOf ? `As of ${asOf} by the device clock. Refreshes every 15 s. Nothing is decided in the browser.` : "What waits for a card, and the command that settles it."}</p>
        </div>
        <div className="head-act">
          <Button className="btn quiet" onPress={() => { void res.refresh(); void overview.refresh(); }}><Icon name="refresh" />Refresh</Button>
        </div>
      </div>
      {!data ? (
        <section className="panel"><Unread loading={res.loading} failure={res.failure} retryIn={res.retryIn} /></section>
      ) : (
        <>
          <StaleStrip at={res.at} failure={res.failure} />
          {confirm ? (
            <section className="panel" aria-labelledby="pc-h">
              <div className="panel-head">
                <h2 id="pc-h">Pending confirm</h2>
                <span className="panel-meta">{`reverts at ${when(confirm.until)} unless confirmed`}</span>
              </div>
              {confirmText ? (
                <CliBlock
                  role="needs the requester or an approver of the change, and your card"
                  intro={<>{"Change "}<K>{confirm.change}</K>{" is applied and waits for a confirm. At the device:"}</>}
                  commands={[{ text: confirmText, label: "Copy the confirm command" }]}
                  outro="The CLI asks for the confirm code and then your PIN once. The console cannot confirm a change."
                  extra={canShow ? <ConfirmCode key={confirm.change} change={confirm.change} command={confirmText} /> : <p className="hint">The confirm code is shown on the Approvals page to a card session of the change&apos;s requester or of an approver.</p>}
                />
              ) : (
                <div className="state">A change is pending confirm, and its id is not one the kernel writes. Inspect it with <code className="k">ns-bos changes list</code>.</div>
              )}
            </section>
          ) : null}
          {data && waiting === 0 && !confirm && trips && requests && pending ? (
            <section className="panel" aria-label="Nothing waits">
              <div className="state">
                <p>Nothing waits for a card.</p>
                <p className="k2">Trips, agent requests and change requests appear here when the kernel holds one.</p>
              </div>
            </section>
          ) : null}
          <Section id="trips" title="Open runaway trips" meta={trips ? <>{plural(trips.length, "trip")}</> : null}>
            {trips ? (
              trips.length === 0 ? <div className="state">No agent is paused by a trip. A trip appears here with the command that releases it.</div> : <Trips trips={trips} now={now} />
            ) : (
              <div className="state">{na}<p className="k2">The kernel could not read the open trips and says no more.</p></div>
            )}
          </Section>
          <Section id="reqs" title="Agent requests" meta={requests ? <>{plural(requests.length, "request")}</> : null}>
            {requests ? (
              requests.length === 0 ? <div className="state">No agent waits for a decision. A refused call appears here once the agent asks for it.</div> : <Requests requests={requests} now={now} />
            ) : (
              <div className="state">{na}<p className="k2">The kernel could not read the agent requests and says no more.</p></div>
            )}
          </Section>
          <Section id="chg" title="Change requests" meta={pending ? <>{plural(pending.length, "request")}{omitted > 0 ? `, ${fmt(omitted)} more not listed` : ""}</> : null}>
            {pending ? (
              pending.length === 0 ? <div className="state">No change request is open. A request is drafted and signed at the CLI with <code className="k">ns-bos changes draft</code>.</div> : <Changes changes={pending} />
            ) : (
              <div className="state">
                {na}
                <p className="k2">The kernel could not read the change requests and says no more.{pendingIds.length > 0 ? " The ids it lists as pending:" : ""}</p>
                {pendingIds.length > 0 ? <p className="mt-2"><IdList ids={pendingIds} /></p> : null}
              </div>
            )}
            {closed ? (
              <dl className="ledger two closed">
                <dt>Applied</dt><dd className="v"><IdList ids={closed.applied} /></dd>
                <dt>Refused</dt><dd className="v"><IdList ids={closed.refused} /></dd>
                <dt>Withdrawn</dt><dd className="v"><IdList ids={closed.withdrawn} /></dd>
              </dl>
            ) : null}
          </Section>
        </>
      )}
    </>
  );
}
