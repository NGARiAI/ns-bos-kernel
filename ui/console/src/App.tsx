import { useCallback, useEffect, useState } from "react";
import { Button, TextField, Input, Label } from "react-aria-components";
import { call, setCsrf, subscribe, type Banner, type SessionInfo } from "./lib/api";
import { Routing } from "./lib/router";
import { SessionCtx, toSession, type Session } from "./lib/session";
import { Frame } from "./components/Frame";
import { Shell } from "./Shell";

const FIX: Record<string, string> = {
  "revocation stale": "The revocation list for your card's CA is out of date. An admin imports a fresh one at the CLI: ns-bos console crl import FILE.",
  "revocation missing": "The device holds no revocation list for your card's CA. An admin imports one at the CLI: ns-bos console crl import FILE.",
  clock: "The device clock reads earlier than its newest audit entries. An admin checks the clock and runs ns-bos console clock-ack.",
  "no console role": "You are enrolled but hold no console role. An admin grants one with a signed change.",
  "not enrolled": "This card is not enrolled on this device. An admin enrols it at the CLI.",
  "not named": "This card is enrolled without a user name. An admin names it at the CLI.",
  revoked: "This card's certificate is revoked.",
  chain: "This card's certificate does not chain to a CA the console trusts.",
  "certificate dates": "This card's certificate is outside its dates.",
  "weak key": "This card's key is not one the console accepts.",
  "enrolment unchecked": "This card's enrolment has no two-admin record yet. An admin completes it at the CLI.",
  "idle operator": "This operator has been idle for longer than the device allows. An admin confirms the card at the CLI.",
  busy: "The device holds as many sessions as it allows for you or in all. Sign out of another session of yours, or wait for one to end, then try again.",
  "replace refused": "This sign-in named a session that belongs to another identity or another kind of sign-in. Reload the page and sign in again.",
  rate: "Too many sign-in attempts. Try again in a minute.",
  source: "This address may not use the console.",
  "console off": "The console is off in the settings in force.",
  held: "The console is held: a revert is waiting for its audit entry.",
  "not recorded": "The kernel could not write the audit entry the sign-in needs, so it refused.",
  "wrong pin": "The PIN is not the one the device made.",
  "test login off": "The test login is off.",
  "test login expired": "The test login has ended.",
  "test login locked": "The test login is locked after three wrong PINs.",
  unavailable: "The kernel is not answering.",
  unreachable: "The console did not answer.",
};

const CLOSED: Record<string, string> = {
  idle: "Signed out after a period without activity.",
  lifetime: "Signed out at the end of the session's lifetime.",
  logout: "Signed out.",
  role: "Signed out: your console role was removed.",
  revoked: "Signed out: your card's certificate is revoked.",
  "certificate changed": "Signed out: the certificate on this connection changed.",
  "test login off": "Signed out: the test login was turned off.",
  "test login expired": "Signed out: the test login ended.",
  "session ended": "Your session ended.",
  "no session": "There is no session.",
};

type Phase = { kind: "consent" } | { kind: "open"; session: Session } | { kind: "closed"; reason: string };

export function App() {
  const [banner, setBanner] = useState<Banner | null>(null);
  const [bannerFailure, setBannerFailure] = useState<string | null>(null);
  const [phase, setPhase] = useState<Phase>({ kind: "consent" });
  const [refusal, setRefusal] = useState<string | null>(null);
  const [pin, setPin] = useState("");
  const [busy, setBusy] = useState(false);

  const loadBanner = useCallback(async () => {
    const outcome = await call<Banner>("/api/banner");
    if (outcome.ok) {
      setBanner(outcome.result);
      setBannerFailure(null);
    } else {
      setBannerFailure(outcome.reason);
    }
  }, []);

  useEffect(() => {
    void loadBanner();
  }, [loadBanner]);

  useEffect(
    () =>
      subscribe("ended", (reason) => {
        setPhase((p) => (p.kind === "open" ? { kind: "closed", reason } : p));
      }),
    [],
  );

  async function accept() {
    if (!banner) return;
    setBusy(true);
    setRefusal(null);
    const testing = banner.test_login === true && pin.trim() !== "";
    const outcome = testing
      ? await call<SessionInfo>("/api/session/test", { method: "POST", body: { pin: pin.trim() } })
      : await call<SessionInfo>("/api/session", { method: "POST", body: { banner_sha256: banner.banner_sha256 } });
    setBusy(false);
    setPin("");
    if (outcome.ok) {
      setCsrf(outcome.result.csrf_token);
      setPhase({ kind: "open", session: toSession(outcome.result) });
    } else {
      setRefusal(outcome.reason);
    }
  }

  const marking = banner?.marking ?? null;

  return (
    <Frame marking={marking} main={phase.kind === "open"}>
      {screen()}
    </Frame>
  );

  function screen() {
  if (phase.kind === "open") {
    return (
      <Routing>
        <SessionCtx.Provider value={phase.session}>
          <Shell onClosed={(reason) => setPhase({ kind: "closed", reason })} />
        </SessionCtx.Provider>
      </Routing>
    );
  }

  if (phase.kind === "closed") {
    return (
      <>
        <main id="main" className="narrow">
          <h1 className="display">Signed out</h1>
          <p className="meta">{CLOSED[phase.reason] ?? `Signed out: ${phase.reason}.`}</p>
          <p className="meta">Remove your card, or sign in again.</p>
          <p className="mt-4">
            <Button className="btn primary" onPress={() => { setPhase({ kind: "consent" }); void loadBanner(); }}>
              Sign in again
            </Button>
          </p>
        </main>
      </>
    );
  }

  const long = (banner?.banner.length ?? 0) > 300;
  return (
    <>
      <main id="main" className="narrow">
        <h1 className="display">NS-BOS console</h1>
        {bannerFailure ? (
          <div className="state" role="alert">
            <p>{FIX[bannerFailure] ?? `The console cannot start a session: ${bannerFailure}.`}</p>
          </div>
        ) : banner ? (
          <>
            <div id="banner" className={`banner${long ? "" : " display"}`} tabIndex={0} role="region" aria-label="Notice and consent">{banner.banner}</div>
            {banner.test_login ? (
              <TextField className="field" type="password" value={pin} onChange={setPin} autoComplete="off">
                <Label>Test PIN</Label>
                <Input className="input mono" spellCheck={false} />
                <p className="sub">Leave this empty to sign in with your card.</p>
              </TextField>
            ) : null}
            {refusal ? (
              <div className="state" role="alert" id="refusal">
                <p>{FIX[refusal] ?? `The console refused the sign-in: ${refusal}.`}</p>
              </div>
            ) : null}
            <p className="mt-4">
              <Button id="accept" className="btn primary" isDisabled={busy} onPress={accept}>
                I understand and accept
              </Button>
            </p>
          </>
        ) : (
          <p className="state sub">Reading from the console</p>
        )}
      </main>
    </>
  );
  }
}
