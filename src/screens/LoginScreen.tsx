import { useEffect, useRef, useState } from "react";
import { api, fetchCsrfToken } from "../api";
import { useAuth } from "../context/AuthContext";
import { authorizeTargetFromSearch, returnTarget } from "../returnTo";
import { AuthShell, DestinationPlate, Doorplate } from "../components/AuthShell";
import { Field } from "../components/Field";
import { Alert, LoadBar, Spinner, StepRow } from "../components/ui";
import { IconKey } from "../components/icons";
import { isTransportMessage, mapLoginError, mapRecoveryError, mapTotpError } from "../errors";

type Step = "step1" | "totp" | "recovery" | "forgot" | "forgot-sent";
type Busy = "" | "passkey" | "password" | "totp" | "recovery" | "forgot";
type ClientLookup = "pending" | "known" | "unknown" | "invalid";

function b64url(buf: ArrayBuffer) {
  return btoa(String.fromCharCode(...new Uint8Array(buf)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}
function fromB64url(s: string): Uint8Array {
  const b = s.replace(/-/g, "+").replace(/_/g, "/");
  return Uint8Array.from(atob(b), c => c.charCodeAt(0));
}

function isAuthorizePath(raw: string): boolean {
  try {
    const u = new URL(raw);
    return u.pathname === "/accounts/authorize";
  } catch {
    return false;
  }
}

export function LoginScreen() {
  const { loginHasPasskeys, login, notice: authNotice, clearNotice } = useAuth();
  const search = window.location.search;
  const hostname = window.location.hostname;
  const origin = window.location.origin;
  const target = returnTarget(search, hostname, origin);
  const authorize = authorizeTargetFromSearch(search, hostname, origin);
  const rawReturn = new URLSearchParams(search).get("return_to");
  const handoffInvalid = !!rawReturn && isAuthorizePath(rawReturn) && !authorize;
  const handoff = !!authorize || handoffInvalid;
  const initialParams = new URLSearchParams(search);
  const expired = handoff && initialParams.get("expired") === "1";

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
  const [notice, setNotice] = useState(expired ? "Your sign-in ended. Sign in again to continue." : authNotice);
  const [busy, setBusy] = useState<Busy>("");
  const [returning, setReturning] = useState(false);

  const [lookup, setLookup] = useState<ClientLookup>(handoffInvalid ? "invalid" : handoff ? "pending" : "unknown");
  const [client, setClient] = useState<{ name: string; redirectUri: string } | null>(null);

  const usernameRef = useRef<HTMLInputElement>(null);
  const passwordRef = useRef<HTMLInputElement>(null);
  const totpRef = useRef<HTMLInputElement>(null);
  const recoveryRef = useRef<HTMLInputElement>(null);
  const forgotEmailRef = useRef<HTMLInputElement>(null);
  const returnTimer = useRef<number | null>(null);
  const conditionalAbort = useRef<AbortController | null>(null);
  const busyRef = useRef<Busy>("");
  busyRef.current = busy;

  useEffect(() => () => {
    if (returnTimer.current) window.clearTimeout(returnTimer.current);
    conditionalAbort.current?.abort();
  }, []);

  function abortConditional() {
    conditionalAbort.current?.abort();
    conditionalAbort.current = null;
  }

  // Conditional passkey autofill (B.5): hint passkeys from the Username field.
  useEffect(() => {
    if (!loginHasPasskeys || step !== "step1" || returning || handoffInvalid || (handoff && lookup === "invalid")) return;
    const pkc = (window as unknown as { PublicKeyCredential?: { isConditionalMediationAvailable?: () => Promise<boolean> } }).PublicKeyCredential;
    if (!pkc?.isConditionalMediationAvailable) return;
    let cancelled = false;
    const controller = new AbortController();
    conditionalAbort.current = controller;
    void (async () => {
      try {
        if (!(await pkc.isConditionalMediationAvailable!())) return;
        const opts = await api("POST", "/api/webauthn/login/start", {}, false);
        if (cancelled || opts.error) return;
        const pk = (opts as unknown as { publicKey: Record<string, unknown> }).publicKey;
        const publicKey = {
          ...(pk as object),
          challenge: fromB64url(pk.challenge as string),
          allowCredentials: ((pk.allowCredentials as { id: string; type: string }[]) || []).map(c => ({
            type: c.type as PublicKeyCredentialType,
            id: fromB64url(c.id),
          })),
        } as unknown as PublicKeyCredentialRequestOptions;
        const assertion = await navigator.credentials.get({
          publicKey,
          mediation: "conditional",
          signal: controller.signal,
        } as unknown as CredentialRequestOptions) as PublicKeyCredential | null;
        if (!assertion || cancelled) return;
        await finishPasskeyAssertion(assertion);
      } catch {
        // Aborted or unavailable — the explicit passkey button stays the path.
      }
    })();
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [loginHasPasskeys, step, returning, handoffInvalid, handoff, lookup]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (!authorize) return;
    let cancelled = false;
    const url = `/api/oauth/client?client_id=${encodeURIComponent(authorize.clientId)}&redirect_uri=${encodeURIComponent(authorize.redirectUri)}`;
    void (async () => {
      const data = await api("GET", url, undefined, false);
      if (cancelled) return;
      if (typeof data.name === "string" && typeof data.redirectUri === "string") {
        setClient({ name: data.name, redirectUri: data.redirectUri });
        setLookup("known");
      } else {
        const raw = typeof data.error === "string" ? data.error : "";
        if (raw === "invalid_request" || raw === "invalid_redirect_uri" || raw === "unknown_client") {
          setLookup("invalid");
        } else {
          setLookup("unknown");
        }
      }
    })();
    return () => { cancelled = true; };
  }, [authorize?.clientId, authorize?.redirectUri]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (step === "totp") totpRef.current?.focus();
    else if (step === "recovery") recoveryRef.current?.focus();
    else if (step === "forgot") forgotEmailRef.current?.focus();
  }, [step]);

  // After an emergency sign-out, start typing at Username.
  useEffect(() => {
    if (authNotice && step === "step1") {
      requestAnimationFrame(() => usernameRef.current?.focus());
    }
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  function clearMessages() {
    setError("");
    setErrorField(null);
    setNotice("");
    clearNotice();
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
      const delay = handoff ? 1500 : 600;
      returnTimer.current = window.setTimeout(() => login(accessToken, csrfToken), delay);
      return;
    }
    login(accessToken, csrfToken);
  }

  async function finishPasskeyAssertion(assertion: PublicKeyCredential) {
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
      throw new Error("passkey finish failed");
    }
    await fetchCsrfToken();
    clearMessages();
    completeLogin(result.accessToken as string);
  }

  async function loginWithPasskey() {
    abortConditional();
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
      await finishPasskeyAssertion(assertion);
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

  function cancelHandoff() {
    if (!authorize) return;
    const u = new URL(authorize.url);
    u.searchParams.set("decision", "deny");
    window.location.href = u.toString();
  }

  const unknownOriginPath = `${origin}/accounts/authorize`;

  let plate: React.ReactNode;
  if (handoffInvalid || (handoff && lookup === "invalid")) {
    plate = (
      <Doorplate
        title="This request doesn’t work"
        lede="The app that sent you here isn’t registered on this Pi, or its return address doesn’t match. Nothing was shared."
      />
    );
  } else if (handoff) {
    const knownClient = lookup === "known" ? client : null;
    const pendingClient = lookup === "pending";
    plate = (
      <Doorplate
        title="Sign in to continue"
        lede={knownClient
          ? `${knownClient.name} wants to use your homelab account. Sign in to continue — other apps on this Pi reuse this sign-in while you stay signed in.`
          : "An app on this Pi wants to use your homelab account. Sign in to continue — other apps on this Pi reuse this sign-in while you stay signed in."}
      >
        <DestinationPlate
          title="This request"
          busy={pendingClient}
          rows={knownClient
            ? [
                { label: "Client", value: knownClient.name, client: true },
                { label: "Returns to", value: knownClient.redirectUri, mono: true },
                { label: "Shares", value: "Your username and whether you’re an admin" },
                { label: "Never sees", value: "Your password, email or passkeys", quiet: true },
              ]
            : pendingClient
            ? [
                { label: "Client", value: "Loading app details…", quiet: true },
                { label: "Returns to", value: <span className="skel dplate-skel" aria-hidden="true" />, mono: true },
                { label: "Shares", value: "Your username and whether you’re an admin" },
                { label: "Never sees", value: "Your password, email or passkeys", quiet: true },
              ]
            : [
                { label: "Client", value: "App details didn’t load", quiet: true },
                { label: "Returns to", value: unknownOriginPath, mono: true },
                { label: "Shares", value: "Your username and whether you’re an admin" },
                { label: "Never sees", value: "Your password, email or passkeys", quiet: true },
              ]}
          foot={knownClient || pendingClient ? undefined : "You can still sign in. The next page shows the app’s details before you allow it."}
        />
      </Doorplate>
    );
  } else if (target) {
    plate = (
      <Doorplate
        title="Sign in to continue"
        lede="After you sign in, this browser goes back to the app that sent you here."
      >
        <DestinationPlate title="Returns to" rows={[{ label: "Address", value: target, mono: true }]} />
      </Doorplate>
    );
  } else {
    plate = <Doorplate title="Sign in" lede="One account for every app on this Pi." />;
  }

  let card: React.ReactNode;

  if (handoffInvalid || (handoff && lookup === "invalid")) {
    card = (
      <>
        <Alert kind="danger" id="form-alert">This app request isn’t valid.</Alert>
        <p className="sub">Nothing was shared. You can still sign in to manage your account.</p>
        <button
          type="button"
          className="btn btn-primary btn-full"
          onClick={() => { window.location.href = import.meta.env.BASE_URL; }}
        >
          Go to sign in
        </button>
      </>
    );
  } else if (returning) {
    const knownClient = lookup === "known" ? client : null;
    if (handoff) {
      if (knownClient && authorize) {
        card = (
          <div role="status">
            <h2>Returning to {knownClient.name}</h2>
            <p className="sub">You’re signed in. Taking you back to <strong>{knownClient.name}</strong>…</p>
            <div className="mt-16"><LoadBar /></div>
            <p className="fine">
              If nothing happens, <a className="link" href={authorize.url}>continue to {knownClient.name}</a>.
            </p>
          </div>
        );
      } else {
        card = (
          <div role="status">
            <h2>Signing you in</h2>
            <p className="sub">You’re signed in. Taking you back to the app that sent you here…</p>
            <p className="fine"><span className="mono">{unknownOriginPath}</span></p>
            <div className="mt-16"><LoadBar /></div>
          </div>
        );
      }
    } else {
      card = (
        <div role="status">
          <h2>Signing you in</h2>
          <p className="sub">You’re signed in. Taking you back to the app that sent you here…</p>
          <p className="fine"><span className="mono">{target}</span></p>
          <div className="mt-16"><LoadBar /></div>
        </div>
      );
    }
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
        <StepRow step={0} total={0} back={goStep1} backText="Back to sign in" label="Reset password" />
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
    const canCancel = handoff && lookup === "known" && !!authorize;
    card = (
      <>
        {notice && <Alert kind="notice">{notice}</Alert>}
        {error && <Alert kind="danger" id="form-alert">{error}</Alert>}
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
            id="username" label="Username" value={username} onChange={(v) => { abortConditional(); setUsername(v); }}
            autoComplete={hasPk ? "username webauthn" : "username"} autoCapitalize="none" autoCorrect="off"
            spellCheck={false} enterKeyHint="next"
            invalid={errorField === "username"} inputRef={usernameRef}
          />
          <Field
            id="password" label="Password" type="password" reveal value={password}
            onChange={(v) => { abortConditional(); setPassword(v); }} autoComplete="current-password" enterKeyHint="go"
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
        {canCancel && (
          <div className="center mt-8">
            <button type="button" className="btn btn-text" onClick={cancelHandoff}>Cancel</button>
          </div>
        )}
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
