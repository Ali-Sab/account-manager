import { useEffect, useRef, useState } from "react";
import { api, fetchCsrfToken } from "../api";
import { useAuth } from "../context/AuthContext";
import { returnTarget } from "../returnTo";
import { AuthShell, DestinationPlate, Doorplate } from "../components/AuthShell";
import { Field } from "../components/Field";
import { Alert, LoadBar, Spinner, StepRow } from "../components/ui";
import { IconKey } from "../components/icons";
import { isTransportMessage, mapLoginError, mapRecoveryError, mapTotpError } from "../errors";

type Step = "step1" | "totp" | "recovery" | "forgot" | "forgot-sent";
type Busy = "" | "passkey" | "password" | "totp" | "recovery" | "forgot";

function b64url(buf: ArrayBuffer) {
  return btoa(String.fromCharCode(...new Uint8Array(buf)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}
function fromB64url(s: string): Uint8Array {
  const b = s.replace(/-/g, "+").replace(/_/g, "/");
  return Uint8Array.from(atob(b), c => c.charCodeAt(0));
}

export function LoginScreen() {
  const { loginHasPasskeys, login } = useAuth();
  const target = returnTarget(window.location.search, window.location.hostname);
  const initialParams = new URLSearchParams(window.location.search);

  const [step, setStep] = useState<Step>(initialParams.get("forgot") === "1" ? "forgot" : "step1");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [mfaToken, setMfaToken] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [recovery, setRecovery] = useState("");
  const [forgotEmail, setForgotEmail] = useState("");
  const [sentEmail, setSentEmail] = useState("");
  const [error, setError] = useState("");
  const [errorField, setErrorField] = useState<string | null>(null);
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState<Busy>("");
  const [returning, setReturning] = useState(false);

  const usernameRef = useRef<HTMLInputElement>(null);
  const passwordRef = useRef<HTMLInputElement>(null);
  const totpRef = useRef<HTMLInputElement>(null);
  const recoveryRef = useRef<HTMLInputElement>(null);
  const forgotEmailRef = useRef<HTMLInputElement>(null);
  const returnTimer = useRef<number | null>(null);
  const busyRef = useRef<Busy>("");
  busyRef.current = busy;

  useEffect(() => () => {
    if (returnTimer.current) window.clearTimeout(returnTimer.current);
  }, []);

  useEffect(() => {
    if (step === "totp") totpRef.current?.focus();
    else if (step === "recovery") recoveryRef.current?.focus();
    else if (step === "forgot") forgotEmailRef.current?.focus();
  }, [step]);

  function clearMessages() {
    setError("");
    setErrorField(null);
    setNotice("");
  }

  function fail(message: string, field: string | null = null) {
    setError(message);
    setErrorField(field);
    setNotice("");
    setBusy("");
    requestAnimationFrame(() => {
      const map: Record<string, React.RefObject<HTMLInputElement | null>> = {
        username: usernameRef, password: passwordRef, totp: totpRef,
        recovery: recoveryRef, forgotEmail: forgotEmailRef,
      };
      if (field && map[field]) map[field].current?.focus();
    });
  }

  function completeLogin(accessToken: string, csrfToken?: string) {
    if (target) {
      setBusy("");
      setReturning(true);
      returnTimer.current = window.setTimeout(() => login(accessToken, csrfToken), 600);
      return;
    }
    login(accessToken, csrfToken);
  }

  async function loginWithPasskey() {
    clearMessages();
    setBusy("passkey");
    try {
      const opts = await api("POST", "/api/webauthn/login/start", {}, false);
      if (opts.error) {
        const raw = opts.error as string;
        fail(isTransportMessage(raw) ? raw : "Passkey sign-in failed. Try again, or use your password below.");
        return;
      }

      const pk = (opts as unknown as { publicKey: Record<string, unknown> }).publicKey;
      const publicKey = {
        ...(pk as object),
        challenge: fromB64url(pk.challenge as string),
        allowCredentials: ((pk.allowCredentials as { id: string; type: string }[]) || []).map(c => ({
          type: c.type as PublicKeyCredentialType,
          id: fromB64url(c.id),
        })),
      } as unknown as PublicKeyCredentialRequestOptions;

      const assertion = await navigator.credentials.get({ publicKey }) as PublicKeyCredential;
      const resp = assertion.response as AuthenticatorAssertionResponse;
      const encoded = {
        id: assertion.id,
        rawId: b64url(assertion.rawId),
        type: assertion.type,
        response: {
          clientDataJSON: b64url(resp.clientDataJSON),
          authenticatorData: b64url(resp.authenticatorData),
          signature: b64url(resp.signature),
          userHandle: resp.userHandle ? b64url(resp.userHandle) : undefined,
        },
      };

      const result = await api("POST", "/api/webauthn/login/finish", encoded, false);
      if (result.error) {
        fail("Passkey sign-in failed. Try again, or use your password below.");
        return;
      }
      await fetchCsrfToken();
      completeLogin(result.accessToken as string);
    } catch (e: unknown) {
      const err = e as { name?: string };
      if (err.name === "NotAllowedError") {
        setError("");
        setErrorField(null);
        setNotice("Passkey sign-in was cancelled. Try again, or use your password below.");
        setBusy("");
      } else {
        fail("Passkey sign-in failed. Try again, or use your password below.");
      }
    }
  }

  async function submitStep1() {
    clearMessages();
    if (!username.trim() || !password) {
      fail("Enter your username and password.", !username.trim() ? "username" : "password");
      return;
    }
    setBusy("password");
    const data = await api("POST", "/api/auth/login", { username: username.trim(), password }, false);
    if (data.error) {
      fail(mapLoginError(data.error as string), "password");
      return;
    }
    setMfaToken(data.mfaToken as string);
    setBusy("");
    setTotpCode("");
    setError("");
    setErrorField(null);
    setStep("totp");
  }

  async function submitTotp(code = totpCode) {
    if (busyRef.current) return;
    clearMessages();
    if (!/^\d{6}$/.test(code)) {
      fail("Enter the 6-digit code from your authenticator app.", "totp");
      return;
    }
    setBusy("totp");
    const data = await api("POST", "/api/auth/mfa", { mfaToken, code }, false);
    if (data.error) {
      fail(mapTotpError(data.error as string), "totp");
      return;
    }
    setBusy("");
    completeLogin(data.accessToken as string, data.csrfToken as string | undefined);
  }

  async function submitRecovery() {
    if (busyRef.current) return;
    clearMessages();
    if (!recovery.trim()) {
      fail("Enter one of your recovery codes.", "recovery");
      return;
    }
    setBusy("recovery");
    const data = await api("POST", "/api/auth/recovery", { mfaToken, code: recovery }, false);
    if (data.error) {
      fail(mapRecoveryError(data.error as string), "recovery");
      return;
    }
    setBusy("");
    completeLogin(data.accessToken as string, data.csrfToken as string | undefined);
  }

  async function submitForgotPassword() {
    clearMessages();
    const em = forgotEmail.trim();
    if (!em || em.indexOf("@") < 1) {
      fail("Enter the email address on your account.", "forgotEmail");
      return;
    }
    setBusy("forgot");
    const data = await api("POST", "/api/auth/forgot-password", { email: em }, false);
    if (data.error) {
      fail(data.error as string);
      return;
    }
    setBusy("");
    setSentEmail(em);
    setStep("forgot-sent");
  }

  function goStep1() {
    clearMessages();
    setTotpCode("");
    setRecovery("");
    setBusy("");
    setStep("step1");
    requestAnimationFrame(() => usernameRef.current?.focus());
  }

  function goForgot() {
    clearMessages();
    setBusy("");
    setStep("forgot");
  }

  function handleTotpChange(val: string) {
    const digits = val.replace(/\D/g, "").slice(0, 6);
    setTotpCode(digits);
    if (digits.length === 6 && !busyRef.current) {
      window.setTimeout(() => { void submitTotp(digits); }, 0);
    }
  }

  const plate = target ? (
    <Doorplate
      title="Sign in to continue"
      lede="After you sign in, this browser goes back to the app that sent you here."
    >
      <DestinationPlate title="Returns to" rows={[{ label: "Address", value: target, mono: true }]} />
    </Doorplate>
  ) : (
    <Doorplate title="Sign in" lede="One account for every app on this Pi." />
  );

  let card: React.ReactNode;

  if (returning) {
    card = (
      <>
        <h2>Signing you in</h2>
        <p className="sub">You’re signed in. Taking you back to the app that sent you here…</p>
        <p className="fine"><span className="mono">{target}</span></p>
        <div className="mt-16"><LoadBar label="Returning to the app" /></div>
      </>
    );
  } else if (step === "forgot-sent") {
    card = (
      <>
        <h2>Check your email</h2>
        <p className="sub">
          If <strong>{sentEmail}</strong> is registered, a reset link is on its way. It works once and expires in 1 hour.
        </p>
        <p className="fine">
          Didn’t get it? Check the spam folder first. If your account has no email address, ask an admin to help you back in.
        </p>
        <div className="mt-16">
          <button type="button" className="btn btn-quiet btn-full" onClick={goStep1}>Back to sign in</button>
        </div>
      </>
    );
  } else if (step === "forgot") {
    card = (
      <>
        <StepRow step={1} total={1} back={goStep1} backText="Back to sign in" label="Reset password" />
        <h2>Reset your password</h2>
        <p className="sub">
          Enter the email address on your account. If it matches, we’ll send a link that resets your password. The link works once and expires in 1 hour.
        </p>
        {error && <Alert kind="danger" id="form-alert">{error}</Alert>}
        <form onSubmit={e => { e.preventDefault(); void submitForgotPassword(); }} noValidate>
          <Field
            id="forgotEmail" label="Email" type="email" value={forgotEmail}
            onChange={setForgotEmail} autoComplete="email" autoCapitalize="none"
            autoCorrect="off" spellCheck={false} enterKeyHint="send"
            invalid={errorField === "forgotEmail"} inputRef={forgotEmailRef}
          />
          <button type="submit" className="btn btn-primary btn-full mt-16" disabled={busy === "forgot"} aria-busy={busy === "forgot" ? "true" : undefined}>
            {busy === "forgot" ? "Sending…" : "Send reset link"}
          </button>
        </form>
      </>
    );
  } else if (step === "totp") {
    card = (
      <>
        <StepRow
          step={2} total={2} back={goStep1} backText="Back"
          backLabel="Back to username and password" label="Step 2 of 2"
        />
        <h2>Enter your authenticator code</h2>
        <p className="sub">
          Signing in as <strong>{username.trim()}</strong>. Open your authenticator app and enter the 6-digit code for this Pi.
        </p>
        {error && <Alert kind="danger" id="form-alert">{error}</Alert>}
        <form onSubmit={e => { e.preventDefault(); void submitTotp(); }} noValidate>
          <Field
            id="totp" label="Authenticator code" value={totpCode} onChange={handleTotpChange}
            otp inputMode="numeric" maxLength={6} autoComplete="one-time-code"
            autoCapitalize="none" autoCorrect="off" spellCheck={false}
            hint="Codes change every 30 seconds." invalid={errorField === "totp"} inputRef={totpRef}
          />
          <button type="submit" className="btn btn-primary btn-full mt-16" disabled={busy === "totp"} aria-busy={busy === "totp" ? "true" : undefined}>
            {busy === "totp" ? "Verifying…" : "Verify"}
          </button>
        </form>
        <div className="center mt-8">
          <button
            type="button" className="btn btn-text"
            onClick={() => { clearMessages(); setBusy(""); setStep("recovery"); }}
          >
            Use a recovery code instead
          </button>
        </div>
      </>
    );
  } else if (step === "recovery") {
    card = (
      <>
        <StepRow
          step={2} total={2} back={() => { clearMessages(); setBusy(""); setStep("totp"); }}
          backText="Back to code" label="Step 2 of 2"
        />
        <h2>Use a recovery code</h2>
        <p className="sub">
          Each code works once. Enter one of the 8 codes you saved when you set up your account — letters and numbers, like <span className="mono">4c9a-71e2-b3</span>.
        </p>
        {error && <Alert kind="danger" id="form-alert">{error}</Alert>}
        <form onSubmit={e => { e.preventDefault(); void submitRecovery(); }} noValidate>
          <Field
            id="recovery" label="Recovery code" value={recovery} onChange={setRecovery}
            mono placeholder="xxxx-xxxx-xx" autoComplete="off" autoCapitalize="none"
            autoCorrect="off" spellCheck={false} enterKeyHint="go"
            invalid={errorField === "recovery"} inputRef={recoveryRef}
          />
          <button type="submit" className="btn btn-primary btn-full mt-16" disabled={busy === "recovery"} aria-busy={busy === "recovery" ? "true" : undefined}>
            {busy === "recovery" ? "Signing in…" : "Sign in"}
          </button>
        </form>
      </>
    );
  } else {
    const hasPk = loginHasPasskeys;
    const pkBusy = busy === "passkey";
    const pwBusy = busy === "password";
    card = (
      <>
        {error && <Alert kind="danger" id="form-alert">{error}</Alert>}
        {notice && <Alert kind="notice">{notice}</Alert>}
        {hasPk && (
          <>
            <button
              type="button"
              className="btn btn-primary btn-full btn-passkey"
              onClick={() => { void loginWithPasskey(); }}
              disabled={pkBusy}
              aria-busy={pkBusy ? "true" : undefined}
            >
              {pkBusy ? <><Spinner />Waiting for your passkey…</> : <><IconKey />Sign in with a passkey</>}
            </button>
            <p className="pk-hint">Use Touch ID, Windows Hello or a security key.</p>
            <div className="or">or use a password</div>
          </>
        )}
        <form onSubmit={e => { e.preventDefault(); void submitStep1(); }} noValidate>
          <Field
            id="username" label="Username" value={username} onChange={setUsername}
            autoComplete="username" autoCapitalize="none" autoCorrect="off"
            spellCheck={false} enterKeyHint="next"
            invalid={errorField === "username"} inputRef={usernameRef}
          />
          <Field
            id="password" label="Password" type="password" reveal value={password}
            onChange={setPassword} autoComplete="current-password" enterKeyHint="go"
            invalid={errorField === "password"} inputRef={passwordRef}
            aside={
              <button type="button" className="linkbtn" onClick={goForgot}>Forgot password?</button>
            }
          />
          <button
            type="submit"
            className={`btn ${hasPk ? "btn-quiet" : "btn-primary"} btn-full mt-16`}
            disabled={pwBusy}
            aria-busy={pwBusy ? "true" : undefined}
          >
            {pwBusy ? "Signing in…" : (hasPk ? "Sign in with password" : "Sign in")}
          </button>
        </form>
      </>
    );
  }

  return (
    <AuthShell
      documentTitle="Sign in — Homelab"
      plate={plate}
      card={card}
      cardLabel="Sign in"
    />
  );
}
