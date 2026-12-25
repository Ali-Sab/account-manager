import { useRef, useState } from "react";
import { api } from "../api";
import { AuthShell, Doorplate } from "../components/AuthShell";
import { Field } from "../components/Field";
import { Alert, Codes } from "../components/ui";
import { mapResetError } from "../errors";

interface Props {
  token: string;
  onDone: () => void;
}

export function ResetPasswordScreen({ token, onDone }: Props) {
  const [newPassword, setNewPassword] = useState("");
  const [newPassword2, setNewPassword2] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);
  const [error, setError] = useState("");
  const [errorField, setErrorField] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [done, setDone] = useState(false);
  const [expired, setExpired] = useState(false);
  const loadingRef = useRef(false);
  loadingRef.current = loading;
  const pwRef = useRef<HTMLInputElement>(null);
  const pw2Ref = useRef<HTMLInputElement>(null);
  const totpRef = useRef<HTMLInputElement>(null);

  function fail(message: string, field: string | null) {
    setError(message);
    setErrorField(field);
    const map: Record<string, React.RefObject<HTMLInputElement | null>> = {
      pw: pwRef, pw2: pw2Ref, totp: totpRef,
    };
    if (field && map[field]) map[field].current?.focus();
  }

  async function submit(code = totpCode) {
    if (loadingRef.current) return;
    setError("");
    setErrorField(null);
    if (newPassword.length < 12) return fail("Your new password needs at least 12 characters.", "pw");
    if (newPassword !== newPassword2) return fail("Passwords don’t match.", "pw2");
    if (!/^\d{6}$/.test(code)) return fail("Enter the 6-digit code from your authenticator app.", "totp");
    setLoading(true);
    try {
      const data = await api("POST", "/api/auth/reset-password", {
        token, newPassword, totpCode: code,
      }, false);
      if (data.error) {
        const mapped = mapResetError(data.error as string);
        if (mapped.expired) {
          setExpired(true);
          setError(mapped.message);
          return;
        }
        fail(mapped.message, /code/i.test(data.error as string) ? "totp" : null);
        return;
      }
      setRecoveryCodes(data.recoveryCodes as string[]);
      setDone(true);
    } finally {
      setLoading(false);
    }
  }

  function handleTotpChange(val: string) {
    const digits = val.replace(/\D/g, "").slice(0, 6);
    setTotpCode(digits);
    if (digits.length === 6 && !loadingRef.current && newPassword.length >= 12 && newPassword === newPassword2) {
      window.setTimeout(() => { void submit(digits); }, 0);
    }
  }

  const plate = (
    <Doorplate
      title="Choose a new password"
      lede="Your reset link works once and expires 1 hour after it was sent. You’ll also need a current code from your authenticator app — and your recovery codes will be replaced."
    />
  );

  let card: React.ReactNode;
  if (done) {
    card = (
      <>
        <h2>Save your new recovery codes</h2>
        <p className="sub">
          Your password was reset, and your old recovery codes no longer work. Store these somewhere safe — you won’t see them again.
        </p>
        <Codes codes={recoveryCodes} title="Your new recovery codes" />
        <button type="button" className="btn btn-primary btn-full mt-16" onClick={onDone}>
          Continue to sign in
        </button>
      </>
    );
  } else if (expired) {
    card = (
      <>
        <h2>This link has expired</h2>
        {error && <Alert kind="danger" id="form-alert">{error}</Alert>}
        <p className="sub">
          Reset links work once and expire after 1 hour. Ask for a new link and it will arrive in a moment.
        </p>
        <button
          type="button" className="btn btn-primary btn-full"
          onClick={() => { window.location.assign(window.location.pathname + "?forgot=1"); }}
        >
          Request a new link
        </button>
      </>
    );
  } else {
    card = (
      <>
        <h2>Reset your password</h2>
        <p className="sub">Pick a new password of at least 12 characters, then confirm it with your authenticator app.</p>
        {error && <Alert kind="danger" id="form-alert">{error}</Alert>}
        <form onSubmit={e => { e.preventDefault(); void submit(); }} noValidate>
          <Field
            id="reset-pw" label="New password" type="password" reveal value={newPassword}
            onChange={setNewPassword} autoComplete="new-password" hint="At least 12 characters."
            enterKeyHint="next" invalid={errorField === "pw"} inputRef={pwRef}
          />
          <Field
            id="reset-pw2" label="Confirm new password" type="password" reveal value={newPassword2}
            onChange={setNewPassword2} autoComplete="new-password" enterKeyHint="next"
            invalid={errorField === "pw2"} inputRef={pw2Ref}
          />
          <Field
            id="reset-totp" label="Authenticator code" value={totpCode}
            onChange={handleTotpChange} inputMode="numeric" maxLength={6}
            autoComplete="one-time-code" autoCapitalize="none" autoCorrect="off" spellCheck={false}
            hint="Your authenticator app shows a new 6-digit code every 30 seconds."
            invalid={errorField === "totp"} inputRef={totpRef}
          />
          <button type="submit" className="btn btn-primary btn-full mt-16" disabled={loading} aria-busy={loading ? "true" : undefined}>
            {loading ? "Resetting…" : "Reset password"}
          </button>
        </form>
      </>
    );
  }

  return (
    <AuthShell documentTitle="Reset password — Homelab" plate={plate} card={card} cardLabel="Reset password" />
  );
}
