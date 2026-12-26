import { Fragment, ReactNode, useEffect } from "react";
import { ThemePicker } from "./ThemePicker";
import { IconArrowLeft } from "./icons";

export function useTitle(title: string) {
  useEffect(() => { document.title = title; }, [title]);
}

function shortHost() {
  try { return window.location.hostname.split(".")[0] || window.location.hostname; } catch { return ""; }
}
function fullHost() {
  try { return window.location.hostname; } catch { return ""; }
}

export function Topbar({ account, onSignOut }: { account?: boolean; onSignOut?: () => void }) {
  return (
    <header className="topbar panel">
      <a className="brand" href="/" aria-label="Homelab home">
        <span className="mark" aria-hidden="true" />
        <span>Homelab</span>
        <span className="host" title={fullHost()}>{shortHost()}</span>
      </a>
      <div className="topbar-right">
        {account && <a className="pill pill-quiet" href="/">Homelab home</a>}
        <ThemePicker />
        {account && <button type="button" className="pill" onClick={onSignOut}>Sign out</button>}
      </div>
    </header>
  );
}

export function Foot() {
  return (
    <footer className="foot">
      <a href="/"><IconArrowLeft />Homelab home</a>
      <span>Account Manager <span className="sep">·</span> one sign-in for every app on this Pi</span>
    </footer>
  );
}

export function Shell({
  title, account, onSignOut, children, foot,
}: {
  title: string;
  account?: boolean;
  onSignOut?: () => void;
  children: ReactNode;
  foot?: ReactNode;
}) {
  useTitle(title);
  return (
    <>
      <a className="skip" href="#main">Skip to main content</a>
      <div className="shell">
        <Topbar account={account} onSignOut={onSignOut} />
        {children}
        {foot}
      </div>
    </>
  );
}

export function Doorplate({ title, lede, children }: { title: string; lede: string; children?: ReactNode }) {
  return (
    <section className="plate" aria-label="About this page">
      <p className="eyebrow">Account Manager</p>
      <h1 className="h1">{title}</h1>
      <p className="lede">{lede}</p>
      {children}
    </section>
  );
}

export interface PlateRow {
  label: string;
  value: ReactNode;
  mono?: boolean;
  client?: boolean;
  quiet?: boolean;
}

export function DestinationPlate({ title, rows, foot, busy }: { title: string; rows: PlateRow[]; foot?: ReactNode; busy?: boolean }) {
  return (
    <div className="dplate" aria-busy={busy ? "true" : undefined}>
      <p className="dplate-title"><span className="dot" aria-hidden="true" />{title}</p>
      <dl>
        {rows.map(r => (
          <Fragment key={r.label}>
            <dt>{r.label}</dt>
            <dd className={`${r.mono ? "mono " : ""}${r.client ? "client " : ""}${r.quiet ? "quiet" : ""}`}>
              {r.value}
            </dd>
          </Fragment>
        ))}
      </dl>
      {foot && <p className="dplate-foot">{foot}</p>}
    </div>
  );
}

export function AuthShell({
  documentTitle, plate, card, cardLabel,
}: {
  documentTitle: string;
  plate: ReactNode;
  card: ReactNode;
  cardLabel: string;
}) {
  return (
    <Shell title={documentTitle} foot={<Foot />}>
      <main className="auth" id="main">
        {plate}
        <section className="card panel" aria-label={cardLabel}>{card}</section>
      </main>
    </Shell>
  );
}
