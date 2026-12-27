import { createContext, useContext, useEffect, useRef, useState } from "react";
import { Button, Dialog, Header, Link, Menu, MenuItem, MenuTrigger, Modal, ModalOverlay, Popover, Section } from "react-aria-components";
import { call, clockSkew, subscribe, type Overview } from "./lib/api";
import { duration, groups, parse, utcClock } from "./lib/format";
import { useResource, type Resource } from "./lib/resource";
import { useRouter } from "./lib/router";
import { useNow, useSession } from "./lib/session";
import { currentTheme, setTheme, type Theme } from "./lib/theme";
import { Icon } from "./components/Icon";
import { Logo } from "./components/Logo";
import { AiBomPage } from "./pages/AiBom";
import { AgentPage } from "./pages/AgentDetail";
import { AgentsPage } from "./pages/Agents";
import { ApprovalsPage } from "./pages/Approvals";
import { AuditPage } from "./pages/Audit";
import { NotFound } from "./pages/NotFound";
import { ModelsPage } from "./pages/Models";
import { OverviewPage } from "./pages/Overview";
import { PeoplePage } from "./pages/People";
import { PosturePage } from "./pages/Posture";
import { SettingsPage } from "./pages/Settings";

const OverviewCtx = createContext<Resource<Overview> | null>(null);
export function useOverview(): Resource<Overview> {
  const value = useContext(OverviewCtx);
  if (!value) throw new Error("no overview");
  return value;
}

type Page = { path: string; label: string };
const GROUPS: { label: string | null; pages: Page[] }[] = [
  { label: null, pages: [{ path: "/", label: "Overview" }] },
  { label: "Operate", pages: [{ path: "/agents", label: "Agents" }, { path: "/approvals", label: "Approvals" }] },
  { label: "Evidence", pages: [{ path: "/audit", label: "Audit log" }, { path: "/posture", label: "Posture" }, { path: "/aibom", label: "AI-BOM and exports" }] },
  { label: "Configuration", pages: [{ path: "/people", label: "People and keys" }, { path: "/models", label: "Models and budgets" }, { path: "/settings", label: "Settings" }] },
];
const ALL = GROUPS.flatMap((g) => g.pages);

function pageFor(path: string): Page | null {
  if (path === "/overview") return ALL[0];
  return ALL.find((p) => (p.path === "/" ? path === "/" : path === p.path || path.startsWith(p.path + "/"))) ?? null;
}

/** The agent name in an address under /agents, decoded; empty for an address that does not decode. */
function agentName(path: string): string {
  try {
    return decodeURIComponent(path.slice("/agents/".length));
  } catch {
    return "";
  }
}

/** True for an address on this machine's own loopback. */
function isLoopback(host: string): boolean {
  const h = host.replace(/^\[|\]$/g, "");
  return h === "localhost" || h === "::1" || /^127(\.\d{1,3}){3}$/.test(h);
}

function waiting(o: Overview | null): number {
  if (!o) return 0;
  const n = (v: unknown) => (typeof v === "number" ? v : 0);
  return n(o.open_trips) + n(o.pending_agent_requests) + (o.pending_confirm ? 1 : 0);
}

export function Shell({ onClosed }: { onClosed: (reason: string) => void }) {
  const session = useSession();
  const router = useRouter();
  const overview = useResource<Overview>("/api/overview", 15);
  const now = useNow(30000);
  const current = pageFor(router.path);
  const count = waiting(overview.data);
  const node = overview.data?.kernel.node ?? null;
  const skew = Math.abs(clockSkew());
  const [signOutNote, setSignOutNote] = useState<string | null>(null);
  const [pagesOpen, setPagesOpen] = useState(false);
  const down = overview.failure && (overview.failure.reason === "unavailable" || overview.failure.reason === "unreachable");

  // On a narrow screen the page list is a menu: it closes when a page is chosen,
  // and focus in the open list moves to the main region, not to the hidden link.
  useEffect(() => {
    const list = document.getElementById("page-list");
    if (list && list.classList.contains("open") && list.contains(document.activeElement)) {
      document.getElementById("main")?.focus();
    }
    setPagesOpen(false);
  }, [router.path]);

  useEffect(() => {
    document.title = current ? `${current.label} - NS-BOS console` : "NS-BOS console";
  }, [current]);

  useEffect(() => {
    const detail = document.getElementById("test-band-detail");
    if (detail) {
      const until = parse(session.test_expires_at ?? session.expires_at);
      detail.textContent = session.test ? `Read-only session as ${session.user} until ${until ? utcClock(until) + " UTC" : "its end"}. ` : "";
    }
  }, [session]);

  const main = router.path.startsWith("/audit") ? (
    <AuditPage />
  ) : router.path === "/posture" ? (
    <PosturePage />
  ) : router.path === "/agents" ? (
    <AgentsPage />
  ) : router.path.startsWith("/agents/") ? (
    <AgentPage name={agentName(router.path)} />
  ) : router.path === "/approvals" ? (
    <ApprovalsPage />
  ) : router.path === "/people" ? (
    <PeoplePage />
  ) : router.path === "/" || router.path === "/overview" ? (
    <OverviewPage />
  ) : router.path === "/models" ? (
    <ModelsPage />
  ) : router.path === "/aibom" ? (
    <AiBomPage />
  ) : router.path === "/settings" ? (
    <SettingsPage />
  ) : (
    <NotFound />
  );

  return (
    <OverviewCtx.Provider value={overview}>
      <>
        <header className="topbar">
          <div className="brand">
            <Logo />
            <span className="sr-only">NGARi </span>
            <span className="prod">NS-BOS <span>Console</span></span>
          </div>
          <div className="device">
            <span>Node <span className="mono">{node ? groups(node.slice(0, 8)).join(" ") : "not available"}</span></span>
            <span className="mono">{window.location.host}</span>
            {isLoopback(window.location.hostname) ? <span>loopback</span> : null}
          </div>
          <div className="top-right">
            {skew > 60000 ? (
              <span className="chip">{`Workstation clock differs from the device by ${duration(skew / 1000)}`}</span>
            ) : null}
            <span className="chip">
              {session.test ? "Read-only, PIN only" : "Read-only console"}
            </span>
            <OperatorMenu onClosed={onClosed} onFailed={setSignOutNote} />
          </div>
        </header>
        {down ? (
          <div className="stripe" role="alert">
            {`The kernel is not answering. Values below are from ${overview.at ? new Date(overview.at).toISOString().slice(11, 19) : "an earlier read"} UTC and are not current.`}
          </div>
        ) : null}
        {signOutNote ? <div className="stripe caution" role="alert" id="signout-note">{signOutNote}</div> : null}
        <LifetimeLine now={now} />
        <div className="body">
          <nav className="sidebar" aria-label="Console pages">
            <Button className="pages-btn" aria-expanded={pagesOpen} aria-controls="page-list" onPress={() => setPagesOpen((v) => !v)}>
              <span>{`Pages`}<span className="sub">{current ? ` \u00b7 ${current.label}` : ""}</span></span>
              <Icon name={pagesOpen ? "chevron" : "caret"} />
            </Button>
            <div id="page-list" className={pagesOpen ? "pagelist open" : "pagelist"}>
            {GROUPS.map((group, gi) => (
              <div key={gi}>
                {group.label ? <div className="side-group" id={`grp-${gi}`}>{group.label}</div> : null}
                <ul aria-labelledby={group.label ? `grp-${gi}` : undefined}>
                  {group.pages.map((page) => (
                    <li key={page.path}>
                      <Link
                        className="side-link"
                        href={page.path}
                        aria-current={current?.path === page.path ? "page" : undefined}
                      >
                        <span>{page.label}</span>
                        {page.path === "/approvals" && count > 0 ? (
                          <>
                            <span className="sr-only">, </span>
                            <span className="count">{count}<span className="sr-only"> waiting</span></span>
                          </>
                        ) : null}
                      </Link>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
            <div className="side-foot">
              <p>Read-only. Changes are signed with a card at the CLI.</p>
              <p className="num">{`${overview.data?.kernel.version ? `Kernel ${overview.data.kernel.version}` : "Kernel version not available"} \u00b7 Console ${__CONSOLE_VERSION__}`}</p>
            </div>
            </div>
          </nav>
          <main id="main" className="main" tabIndex={-1}>{main}</main>
        </div>
        <IdleGuard onClosed={onClosed} />
      </>
    </OverviewCtx.Provider>
  );
}

function LifetimeLine({ now }: { now: number }) {
  const session = useSession();
  const end = parse(session.expires_at);
  if (!end) return null;
  const left = (end.getTime() - now) / 1000;
  if (left > 300) return null;
  return (
    <div className="stripe caution" role="status">
      {`Your session ends at ${utcClock(end)} UTC (the session's lifetime limit). Sign in again with your card after.`}
    </div>
  );
}

function OperatorMenu({ onClosed, onFailed }: { onClosed: (reason: string) => void; onFailed: (note: string) => void }) {
  const session = useSession();
  const [theme, setThemeState] = useState<Theme>(currentTheme());
  const end = parse(session.expires_at);
  const role = session.roles.find((r) => r.startsWith("console-")) ?? "no console role";
  const until = end ? `${utcClock(end)} UTC` : "its end";
  const choose = (next: Theme) => {
    setTheme(next);
    setThemeState(next);
  };
  return (
    <MenuTrigger>
      <Button className="user">
        <span className="who">
          <span className="name">{session.name}</span>
          <span className="sub"><span className="mono">{role}</span>{` \u00b7 ${session.test ? "PIN" : "card"}`}</span>
        </span>
        <span className="sr-only">{`, session until ${until}`}</span>
        <Icon name="chevron" />
      </Button>
      <Popover className="popover" placement="bottom end">
        <div className="menu-head">
          <div>{session.name}</div>
          <div className="sub"><span className="mono">{session.user}</span>, <span className="mono">{role}</span></div>
          <div className="sub">{session.test ? "Factor: PIN only" : "Factor: card and PIN"}</div>
          <div className="sub">{`Session until ${until}`}</div>
        </div>
        <Menu className="menu" aria-label="Operator menu">
          <Section>
            <Header className="menu-label">Theme</Header>
            {(["system", "light", "dark"] as Theme[]).map((t) => (
              <MenuItem key={t} id={t} className="menu-item" textValue={t} onAction={() => choose(t)}>
                {`${t === "system" ? "System" : t === "light" ? "Light" : "Dark"}${theme === t ? " (current)" : ""}`}
              </MenuItem>
            ))}
          </Section>
          <Section>
            <MenuItem
              id="signout"
              className="menu-item"
              onAction={async () => {
                const outcome = await call("/api/logout", { method: "POST" });
                if (outcome.ok) {
                  onClosed("logout");
                } else if (outcome.reason === "csrf") {
                  onFailed("Sign out was refused. Another tab in this browser holds a newer session, so this tab cannot act on it. Sign out in that tab.");
                } else {
                  onFailed(`Sign out failed (${outcome.reason}). The session may still be open. Try again, or close this browser.`);
                }
              }}
            >
              Sign out
            </MenuItem>
          </Section>
        </Menu>
      </Popover>
    </MenuTrigger>
  );
}

/** The idle countdown: a prompt in the last seconds, and an end when time runs out. */
function IdleGuard({ onClosed }: { onClosed: (reason: string) => void }) {
  const session = useSession();
  const last = useRef(performance.now());
  const [left, setLeft] = useState<number | null>(null);
  const [said, setSaid] = useState("");

  useEffect(() => subscribe("activity", () => { last.current = performance.now(); }), []);

  useEffect(() => {
    const touch = () => {
      if (performance.now() - last.current > 15000) {
        last.current = performance.now();
        void call("/api/session/activity", { method: "POST" });
      }
    };
    window.addEventListener("keydown", touch);
    window.addEventListener("pointerdown", touch);
    return () => {
      window.removeEventListener("keydown", touch);
      window.removeEventListener("pointerdown", touch);
    };
  }, []);

  useEffect(() => {
    const id = window.setInterval(() => {
      const remaining = session.idle_seconds - (performance.now() - last.current) / 1000;
      if (remaining <= 0) {
        onClosed("idle");
        return;
      }
      setLeft(remaining <= session.warning_seconds ? Math.ceil(remaining) : null);
      if ([60, 30, 10].includes(Math.ceil(remaining)) && remaining <= session.warning_seconds) {
        setSaid(`Signing out in ${Math.ceil(remaining)} seconds.`);
      }
    }, 1000);
    return () => window.clearInterval(id);
  }, [session, onClosed]);

  const stay = () => {
    last.current = performance.now();
    setLeft(null);
    void call("/api/session/activity", { method: "POST" });
  };

  return (
    <>
      <div className="sr-only" aria-live="polite" role="status">{said}</div>
      <ModalOverlay isOpen={left !== null} className="overlay" isDismissable={false} onOpenChange={(open) => { if (!open) stay(); }}>
        <Modal>
          <Dialog role="alertdialog" className="dialog" aria-label="Signing out soon">
            <h2>{`Signing out in ${left ?? 0} s`}</h2>
            <p>No activity for a while. Stay signed in to keep this session.</p>
            <Button autoFocus className="btn primary" onPress={stay}>Stay signed in</Button>
          </Dialog>
        </Modal>
      </ModalOverlay>
    </>
  );
}
