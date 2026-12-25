export type Theme = "light" | "dark" | "system";

export function currentTheme(): Theme {
  try {
    const saved = window.localStorage.getItem("nsbos.theme");
    if (saved === "light" || saved === "dark") return saved;
  } catch {
    // storage is unavailable
  }
  return "system";
}

/** Applies and keeps the theme; the only value the console stores in the browser. */
export function setTheme(theme: Theme): void {
  const root = document.documentElement;
  try {
    if (theme === "system") window.localStorage.removeItem("nsbos.theme");
    else window.localStorage.setItem("nsbos.theme", theme);
  } catch {
    // the choice applies for this page only
  }
  if (theme === "system") root.removeAttribute("data-theme");
  else root.setAttribute("data-theme", theme);
}
