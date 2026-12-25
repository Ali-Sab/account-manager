import { useEffect, useRef } from "react";
import { Alert, Codes, CopyButton, StepRow } from "./ui";
import { Field } from "./Field";

export function QrStep({ formatted, secret, qrUrl, onNext }: { formatted: string; secret: string; qrUrl: string; onNext: () => void }) {
  return (
    <>
      <StepRow step={1} total={3} />
      <h2>Connect your authenticator app</h2>
      <p className="sub">Scan this QR code with Google Authenticator, Authy, 1Password or any app that shows 6-digit codes.</p>
      <div className="qr-tile">
        {qrUrl
          ? <img src={qrUrl} alt="QR code for your authenticator app" style={{ width: "100%", height: "100%" }} />
          : <span className="spinner" aria-hidden="true" />}
      </div>
      <p className="hint" style={{ textAlign: "center", margin: "0 0 8px" }}>
        {formatted ? "Can’t scan it? Enter this key in the app:" : "Preparing your setup key…"}
      </p>
      {formatted && (
        <div className="manual-key">
          <code>{formatted}</code>
          <CopyButton text={secret} label="Copy key" />
        </div>
      )}
      <button type="button" className="btn btn-primary btn-full mt-16" onClick={onNext} disabled={!qrUrl}>
        I’ve scanned it
      </button>
    </>
  );
}

export interface ConfirmValues {
  username: string;
  email: string;
  password: string;
  password2: string;
  totpCode: string;
}

export type ConfirmField = "username" | "password" | "password2" | "totp" | null;

export function createEmptyConfirm(): ConfirmValues {
  return { username: "", email: "", password: "", password2: "", totpCode: "" };
}

export function validateConfirm(v: ConfirmValues): { error: string; field: ConfirmField } | null {
  if (!v.username.trim()) return { error: "Choose a username.", field: "username" };
  if (v.password.length < 12) return { error: "Your password needs at least 12 characters.", field: "password" };
  if (v.password !== v.password2) return { error: "Passwords don’t match.", field: "password2" };
  if (!/^\d{6}$/.test(v.totpCode)) return { error: "Enter the 6-digit code from your authenticator app.", field: "totp" };
  return null;
}

export function ConfirmStep({
  kind, values, onChange, error, errorField, loading, onBack, onSubmit,
}: {
  kind: "setup" | "invite";
  values: ConfirmValues;
  onChange: (v: ConfirmValues) => void;
  error: string;
  errorField: ConfirmField;
  loading: boolean;
  onBack: () => void;
  onSubmit: () => void;
}) {
  const prefix = kind;
  const usernameRef = useRef<HTMLInputElement>(null);
  const passwordRef = useRef<HTMLInputElement>(null);
  const password2Ref = useRef<HTMLInputElement>(null);
  const totpRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    const map = { username: usernameRef, password: passwordRef, password2: password2Ref, totp: totpRef };
    if (errorField && map[errorField]) map[errorField].current?.focus();
  }, [errorField, error]);

  function set(patch: Partial<ConfirmValues>) { onChange({ ...values, ...patch }); }

  return (
    <form onSubmit={e => { e.preventDefault(); onSubmit(); }} noValidate>
      <StepRow step={2} total={3} back={onBack} backText="Back" label="Step 2 of 3" />
      <h2>Create your account</h2>
      <p className="sub">These details sign you in to every app on this Pi. You can add a passkey later in Account Settings.</p>
      {error && <Alert kind="danger" id="form-alert">{error}</Alert>}
      <Field
        id={`${prefix}-username`} label="Username" value={values.username}
        onChange={v => set({ username: v })} autoComplete="username"
        autoCapitalize="none" autoCorrect="off" spellCheck={false} enterKeyHint="next"
        invalid={errorField === "username"} inputRef={usernameRef}
      />
      <Field
        id={`${prefix}-email`} label="Email" opt="(optional — for password reset)" type="email"
        value={values.email} onChange={v => set({ email: v })} autoComplete="email"
        autoCapitalize="none" autoCorrect="off" enterKeyHint="next"
      />
      <div className="grid2">
        <Field
          id={`${prefix}-pw`} label="Password" type="password" reveal value={values.password}
          onChange={v => set({ password: v })} autoComplete="new-password"
          hint="At least 12 characters." enterKeyHint="next"
          invalid={errorField === "password"} inputRef={passwordRef}
        />
        <Field
          id={`${prefix}-pw2`} label="Confirm password" type="password" reveal value={values.password2}
          onChange={v => set({ password2: v })} autoComplete="new-password"
          enterKeyHint="next" invalid={errorField === "password2"} inputRef={password2Ref}
        />
      </div>
      <Field
        id={`${prefix}-totp`} label="Authenticator code" value={values.totpCode}
        onChange={v => set({ totpCode: v.replace(/\D/g, "").slice(0, 6) })}
        inputMode="numeric" maxLength={6} autoComplete="one-time-code"
        autoCapitalize="none" autoCorrect="off" spellCheck={false}
        hint="Enter the 6-digit code shown in your authenticator app."
        invalid={errorField === "totp"} inputRef={totpRef}
      />
      <div className="btn-row mt-16">
        <button type="submit" className="btn btn-primary grow" disabled={loading} aria-busy={loading ? "true" : undefined}>
          {loading ? "Creating account…" : "Create account"}
        </button>
      </div>
    </form>
  );
}

export function DoneStep({ codes, email, onDone }: { codes: string[]; email: string; onDone: () => void }) {
  return (
    <>
      <StepRow step={3} total={3} label="Step 3 of 3" />
      <h2>Save your recovery codes</h2>
      <p className="sub">Store these somewhere safe. Each code works once — they’re your only way back in if you lose your authenticator.</p>
      <Codes codes={codes} title="Your recovery codes" note="This is the only time they are shown." />
      {email && (
        <div className="mt-12">
          <Alert kind="ok">
            Check your inbox — we sent a verification link to <strong>{email}</strong>.
          </Alert>
        </div>
      )}
      <button type="button" className="btn btn-primary btn-full mt-16" onClick={onDone}>Continue to sign in</button>
    </>
  );
}
