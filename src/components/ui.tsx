import { ReactNode, useEffect, useRef, useState } from "react";
import { IconAlert, IconArrowLeft, IconCheck, IconCopy, IconInfo } from "./icons";

export type AlertKind = "danger" | "notice" | "ok" | "warn";

export function Alert({ kind, children, id }: { kind: AlertKind; children: ReactNode; id?: string }) {
  const icon = kind === "danger" || kind === "warn" ? <IconAlert /> : kind === "ok" ? <IconCheck /> : <IconInfo />;
  return (
    <div className={`alert alert-${kind}`} id={id} role={kind === "danger" ? "alert" : "status"}>
      {icon}
      <span>{children}</span>
    </div>
  );
}

export function Spinner() {
  return <span className="spinner" aria-hidden="true" />;
}

export function LoadBar() {
  return <div className="loadbar" aria-hidden="true" />;
}

export function Mark() {
  return <span className="mark" aria-hidden="true" />;
}

export function Badge({ children, variant }: { children: ReactNode; variant?: "solid" | "you" }) {
  return <span className={`badge${variant ? " " + variant : ""}`}>{children}</span>;
}

export function Meter({ left, total = 8 }: { left: number; total?: number }) {
  const cls = left === 0 ? " none" : left <= 2 ? " low" : "";
  const segs = [];
  for (let i = 0; i < total; i++) segs.push(<i key={i} className={i < left ? "on" : ""} />);
  return <span className={`meter${cls}`} aria-hidden="true">{segs}</span>;
}

export function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  const timer = useRef<number | null>(null);
  useEffect(() => () => { if (timer.current) window.clearTimeout(timer.current); }, []);

  function markCopied() {
    setCopied(true);
    if (timer.current) window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setCopied(false), 1600);
  }

  function copy() {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(markCopied, markCopied);
      } else {
        markCopied();
      }
    } catch {
      markCopied();
    }
  }

  return (
    <button type="button" className={`copybtn${copied ? " done" : ""}`} onClick={copy}>
      <IconCopy />
      <span>{copied ? "Copied!" : label}</span>
    </button>
  );
}

export function Codes({ codes, title, note }: { codes: string[]; title: string; note?: ReactNode }) {
  return (
    <div>
      <div className="codes-head">
        <span className="label">{title}</span>
        <CopyButton text={codes.join("\n")} label="Copy all" />
      </div>
      <ul className="codes">
        {codes.map(c => <li key={c}>{c}</li>)}
      </ul>
      {note && <p className="code-note">{note}</p>}
    </div>
  );
}

export function StepRow({
  step, total, back, backText = "Back", backLabel, label,
}: {
  step: number;
  total: number;
  back?: () => void;
  backText?: string;
  backLabel?: string;
  label?: string;
}) {
  const bars = [];
  for (let i = 1; i <= total; i++) bars.push(<i key={i} className={i <= step ? "on" : ""} />);
  return (
    <div className="card-head">
      {back ? (
        <button type="button" className="backlink" onClick={back} aria-label={backLabel}>
          <IconArrowLeft />{backText}
        </button>
      ) : <span />}
      {total > 0 ? (
        <span className="stepline" aria-label={`Step ${step} of ${total}`}>
          <span className="stepbar" aria-hidden="true">{bars}</span>
          {label || `Step ${step} of ${total}`}
        </span>
      ) : label ? <span className="stepline">{label}</span> : <span />}
    </div>
  );
}
