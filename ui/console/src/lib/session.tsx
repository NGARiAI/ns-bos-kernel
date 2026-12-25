import { createContext, useContext, useEffect, useState } from "react";
import { deviceNow, type SessionInfo } from "./api";

export type Session = SessionInfo & { operator: boolean; isAdmin: boolean; test: boolean };
export const SessionCtx = createContext<Session | null>(null);

export function useSession(): Session {
  const value = useContext(SessionCtx);
  if (!value) throw new Error("no session");
  return value;
}

export function toSession(info: SessionInfo): Session {
  return {
    ...info,
    operator: info.roles.includes("console-operator") && !info.test_mode,
    isAdmin: info.admin === true,
    test: info.test_mode === true,
  };
}

/** The device's clock in milliseconds, read again every `ms`. */
export function useNow(ms = 60000): number {
  const [now, setNow] = useState(deviceNow());
  useEffect(() => {
    setNow(deviceNow());
    const id = window.setInterval(() => setNow(deviceNow()), ms);
    return () => window.clearInterval(id);
  }, [ms]);
  return now;
}
