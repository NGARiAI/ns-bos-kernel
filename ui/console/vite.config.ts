import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig, type Plugin } from "vite";

const here = fileURLToPath(new URL(".", import.meta.url));
const OUT = process.env.NSBOS_UI_OUT ? resolve(process.env.NSBOS_UI_OUT) : resolve(here, "../../packaging/console-ui");
const CONSOLE_VERSION = (JSON.parse(readFileSync(resolve(here, "package.json"), "utf8")) as { version: string }).version;
const THEME = readFileSync(resolve(here, "src/theme-init.js"));
const THEME_NAME = `assets/theme-${createHash("sha256").update(THEME).digest("hex").slice(0, 8)}.js`;

/** Every file under a directory as a sorted list of "/"-separated paths. */
function listFiles(root: string, prefix = ""): string[] {
  const found: string[] = [];
  for (const entry of readdirSync(resolve(root, prefix), { withFileTypes: true })) {
    const path = prefix ? `${prefix}/${entry.name}` : entry.name;
    if (entry.isDirectory()) found.push(...listFiles(root, path));
    else found.push(path);
  }
  return found.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

const NOTICES_NAME = "assets/THIRD-PARTY-NOTICES.txt";
/** Packages that hold only type declarations: nothing of them is built in. */
const TYPE_ONLY = ["@types/", "csstype"];
/** Development packages whose own code is in the built files: the stylesheet
 *  carries the base rules of Tailwind CSS (MIT), which is credited. The
 *  plugin that runs it at build time puts nothing of itself in. */
const BUILD_TIME_SHIPPED = ["tailwindcss"];

/** The licence text of each package that ships and of both typefaces, in one
 *  file with a fixed order, so the same lock always gives the same bytes. */
function notices(): string {
  const lock = JSON.parse(readFileSync(resolve(here, "package-lock.json"), "utf8")) as {
    packages: Record<string, { version: string; dev?: boolean; license?: string }>;
  };
  const shipped = Object.entries(lock.packages)
    .filter(([key, entry]) => {
      const name = key.split("node_modules/").pop()!;
      return key !== "" && (!entry.dev || BUILD_TIME_SHIPPED.includes(name)) && !TYPE_ONLY.some((t) => name.startsWith(t));
    })
    .map(([key, entry]) => ({ key, name: key.split("node_modules/").pop()!, entry }))
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  const parts = ["Licence notices for the packages and typefaces this web interface ships.\n"];
  for (const { key, name, entry } of shipped) {
    const dir = resolve(here, key);
    const file = readdirSync(dir).filter((f) => /^(licen[cs]e|copying)(\.[a-z]+)?$/i.test(f)).sort()[0];
    const text = file ? readFileSync(resolve(dir, file), "utf8").trim() : `${entry.license ?? "No licence named"}. The package ships no licence file.`;
    parts.push(`${"=".repeat(72)}\n${name} ${entry.version} (${entry.license ?? "licence not named"})\n${"=".repeat(72)}\n${text}\n`);
  }
  for (const name of ["atkinson-hyperlegible-next", "atkinson-hyperlegible-mono"]) {
    const file = resolve(here, `src/fonts/OFL-${name}.txt`);
    if (!existsSync(file)) throw new Error(`${file} is missing`);
    parts.push(`${"=".repeat(72)}\n${name} typeface (OFL-1.1)\n${"=".repeat(72)}\n${readFileSync(file, "utf8").trim()}\n`);
  }
  return parts.join("\n");
}

/** The files the console's own policy needs from the build: the pre-paint
 *  theme script, font preloads, and the manifest the console checks at start. */
function consoleFiles(): Plugin {
  return {
    name: "console-files",
    generateBundle() {
      this.emitFile({ type: "asset", fileName: THEME_NAME, source: THEME });
      this.emitFile({ type: "asset", fileName: NOTICES_NAME, source: notices() });
    },
    transformIndexHtml: {
      order: "post",
      handler(_html, ctx) {
        const tags: { tag: string; attrs: Record<string, string | boolean>; injectTo: "head-prepend" | "head" }[] = [
          { tag: "script", attrs: { src: `/${THEME_NAME}` }, injectTo: "head-prepend" },
        ];
        const names = Object.keys(ctx.bundle ?? {}).filter((n) => n.endsWith(".woff2")).sort();
        for (const name of names) {
          tags.push({
            tag: "link",
            attrs: { rel: "preload", as: "font", type: "font/woff2", crossorigin: "", href: `/${name}` },
            injectTo: "head",
          });
        }
        return tags;
      },
    },
    closeBundle() {
      const files = listFiles(OUT)
        .filter((path) => path !== "asset-manifest.json")
        .map((path) => {
          const body = readFileSync(resolve(OUT, path));
          return { path, size: body.length, sha256: createHash("sha256").update(body).digest("hex") };
        });
      const manifest = JSON.stringify({ version: 1, files }, null, 2) + "\n";
      writeFileSync(resolve(OUT, "asset-manifest.json"), manifest);
    },
  };
}

/** Two places in React Aria add a <style> element at run time, which the
 *  console's policy refuses. The one rule that matters is in styles.css
 *  instead. Each removal must match exactly once and each file must be seen,
 *  so a changed library fails the build. */
function noRuntimeStyle(): Plugin {
  const removals: Record<string, string> = {
    "react-aria/dist/private/interactions/usePress.mjs": "ownerDocument.head.prepend(style);",
    "react-aria/dist/private/overlays/usePreventScroll.mjs": "document.head.prepend(style);",
  };
  const seen = new Set<string>();
  return {
    name: "no-runtime-style",
    enforce: "pre",
    transform(code, id) {
      for (const [file, text] of Object.entries(removals)) {
        if (id.replace(/\\/g, "/").endsWith(file)) {
          const found = code.split(text).length - 1;
          if (found !== 1) throw new Error(`${file}: the style injection was found ${found} times, not once`);
          seen.add(file);
          return { code: code.replace(text, ""), map: null };
        }
      }
      return null;
    },
    buildEnd() {
      for (const file of Object.keys(removals)) {
        if (!seen.has(file)) throw new Error(`${file}: never loaded, so its style injection was not removed`);
      }
    },
  };
}

export default defineConfig({
  root: here,
  base: "/",
  define: { __CONSOLE_VERSION__: JSON.stringify(CONSOLE_VERSION) },
  plugins: [noRuntimeStyle(), react(), tailwindcss(), consoleFiles()],
  build: {
    outDir: OUT,
    emptyOutDir: true,
    target: "es2022",
    sourcemap: false,
    assetsInlineLimit: 0,
    cssCodeSplit: false,
    modulePreload: { polyfill: false },
    reportCompressedSize: false,
    rollupOptions: {
      input: { index: resolve(here, "index.html"), "index-test": resolve(here, "index-test.html") },
    },
  },
});
