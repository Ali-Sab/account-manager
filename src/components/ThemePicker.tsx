import { useEffect, useRef, useState } from "react";
import { FAMILIES, Family, THEMES, lastSchemeFor, setTheme, useTheme } from "../themes";

export function ThemePicker() {
  const { id, family } = useTheme();
  const [open, setOpen] = useState(false);
  const wrapRef = useRef<HTMLSpanElement>(null);
  const btnRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!open) return;
    function onDocDown(e: MouseEvent) {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) setOpen(false);
    }
    function onKey(e: KeyboardEvent) {
      if (e.key === "Escape") {
        setOpen(false);
        btnRef.current?.focus();
      }
    }
    document.addEventListener("mousedown", onDocDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDocDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);

  function pick(next: string) {
    setTheme(next);
  }

  const familyCards = FAMILIES.map(fam => {
    const active = family === fam;
    const sch = active ? id.slice(id.indexOf("-") + 1) : lastSchemeFor(fam);
    return (
      <button
        key={fam}
        type="button"
        className="theme-card"
        id={`tf-${fam}`}
        aria-pressed={active ? "true" : "false"}
        onClick={() => pick(`${fam}-${sch}`)}
      >
        <span className="tp" data-theme={fam} data-scheme={sch} aria-hidden="true">
          <span className="tp-title" />
          <span className="tp-row"><i /><i /><i /></span>
          <span className="tp-btn" />
        </span>
        <span className="tp-name">{THEMES[fam].label}</span>
      </button>
    );
  });

  const swatches = Object.keys(THEMES[family].schemes).map(sch => {
    const next = `${family}-${sch}`;
    const active = id === next;
    return (
      <button
        key={next}
        type="button"
        className="swatch"
        id={`ts-${next}`}
        aria-pressed={active ? "true" : "false"}
        onClick={() => pick(next)}
      >
        <span className="sw-name">{THEMES[family].schemes[sch]}</span>
        <span className="sw-dots" data-theme={family} data-scheme={sch} aria-hidden="true">
          <i /><i /><i /><i />
        </span>
      </button>
    );
  });

  return (
    <span className="theme-picker" ref={wrapRef}>
      <button
        type="button"
        ref={btnRef}
        className="pill"
        id="themeBtn"
        aria-expanded={open ? "true" : "false"}
        aria-controls="theme-panel"
        onClick={() => setOpen(o => !o)}
      >
        Theme
      </button>
      {open && (
        <div className="theme-panel" id="theme-panel" role="group" aria-label="Theme">
          <div className="theme-gallery">{familyCards}</div>
          <div className="scheme-gallery">{swatches}</div>
        </div>
      )}
    </span>
  );
}
