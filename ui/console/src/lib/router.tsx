import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { RouterProvider } from "react-aria-components";

type Location = { path: string; search: URLSearchParams };
type Router = Location & { navigate: (to: string, replace?: boolean) => void };

const Ctx = createContext<Router | null>(null);

function here(): Location {
  return { path: window.location.pathname, search: new URLSearchParams(window.location.search) };
}

/** A small history router over the browser's own history. */
export function Routing({ children }: { children: ReactNode }) {
  const [loc, setLoc] = useState<Location>(here);
  useEffect(() => {
    const on = () => setLoc(here());
    window.addEventListener("popstate", on);
    return () => window.removeEventListener("popstate", on);
  }, []);
  const navigate = useCallback((to: string, replace = false) => {
    if (replace) window.history.replaceState(null, "", to);
    else window.history.pushState(null, "", to);
    setLoc(here());
    const target = to.includes("#") ? to.slice(to.indexOf("#") + 1) : "";
    if (target) window.requestAnimationFrame(() => document.getElementById(decodeURIComponent(target))?.scrollIntoView());
  }, []);
  const value = useMemo(() => ({ ...loc, navigate }), [loc, navigate]);
  return (
    <Ctx.Provider value={value}>
      <RouterProvider navigate={(to) => navigate(String(to))} useHref={(href) => href}>
        {children}
      </RouterProvider>
    </Ctx.Provider>
  );
}

export function useRouter(): Router {
  const value = useContext(Ctx);
  if (!value) throw new Error("no router");
  return value;
}
