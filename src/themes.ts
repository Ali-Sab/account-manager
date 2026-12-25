import { useSyncExternalStore } from "react";

export type Family = "aurora" | "paper";

export const THEMES: Record<Family, { label: string; schemes: Record<string, string> }> = {
  aurora: {
    label: "Aurora",
    schemes: { nebula: "Nebula", ember: "Ember", tide: "Tide", flora: "Flora", dusk: "Dusk", ice: "Ice" },
  },
  paper: {
    label: "Paper",
    schemes: { violet: "Violet", terracotta: "Terracotta", forest: "Forest", harbor: "Harbor", plum: "Plum", ochre: "Ochre" },
  },
};

export const FAMILIES: Family[] = ["aurora", "paper"];
export const FALLBACK: Record<Family, string> = { aurora: "nebula", paper: "violet" };

function ls(key: string): string | null {
  try { return localStorage.getItem(key); } catch { return null; }
}
function lsSet(key: string, val: string) {
  try { localStorage.setItem(key, val); } catch { /* private mode */ }
}

export function splitId(id: unknown): { family: Family; scheme: string } | null {
  if (typeof id !== "string") return null;
  const i = id.indexOf("-");
  if (i < 0) return null;
  const family = id.slice(0, i) as Family;
  const scheme = id.slice(i + 1);
  if (!THEMES[family] || !Object.prototype.hasOwnProperty.call(THEMES[family].schemes, scheme)) return null;
  return { family, scheme };
}

export function prefFromStored(family: Family): string | null {
  let v = ls("theme-" + family);
  if (!v) return null;
  if (v.indexOf(family + "-") === 0) v = v.slice(family.length + 1);
  return Object.prototype.hasOwnProperty.call(THEMES[family].schemes, v) ? v : null;
}

export function initialTheme(): string {
  try {
    const params = new URLSearchParams(window.location.search);
    const pt = params.get("theme") as Family | null;
    const ps = params.get("scheme");
    if (pt && THEMES[pt]) {
      const s = ps && Object.prototype.hasOwnProperty.call(THEMES[pt].schemes, ps)
        ? ps
        : (prefFromStored(pt) || FALLBACK[pt]);
      return pt + "-" + s;
    }
    const stored = ls("theme");
    if (splitId(stored)) return stored as string;
    const light = window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches;
    return light ? "paper-violet" : "aurora-nebula";
  } catch {
    return "aurora-nebula";
  }
}

let currentId = initialTheme();

function applyTheme(id: string) {
  const p = splitId(id);
  if (!p) return;
  document.documentElement.dataset.theme = p.family;
  document.documentElement.dataset.scheme = p.scheme;
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) {
    meta.setAttribute("content", p.family === "aurora" ? "#0a0e19" : p.scheme === "forest" ? "#f5faf5" : "#f7f5f0");
  }
}

// Ensure the DOM matches the store after React mounts (the pre-paint script already agrees).
applyTheme(currentId);

const listeners = new Set<() => void>();

export function setTheme(id: string) {
  const p = splitId(id);
  if (!p) return;
  currentId = id;
  applyTheme(id);
  lsSet("theme", id);
  lsSet("theme-" + p.family, p.scheme);
  listeners.forEach(l => l());
}

export function lastSchemeFor(family: Family): string {
  const p = splitId(currentId);
  if (p && p.family === family) return p.scheme;
  return prefFromStored(family) || FALLBACK[family];
}

function subscribe(cb: () => void) {
  listeners.add(cb);
  return () => { listeners.delete(cb); };
}

export function useTheme() {
  const id = useSyncExternalStore(subscribe, () => currentId, () => currentId);
  const p = splitId(id) || { family: "aurora" as Family, scheme: "nebula" };
  return { id, family: p.family, scheme: p.scheme, setTheme, lastSchemeFor };
}
