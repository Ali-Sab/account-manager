import { useEffect, useRef, useState } from "react";
import { api } from "../api";
import { AuthShell, Doorplate } from "../components/AuthShell";
import { Alert } from "../components/ui";
import {
  ConfirmField, ConfirmStep, ConfirmValues, DoneStep, QrStep,
  createEmptyConfirm, validateConfirm,
} from "../components/Wizard";
import { mapSetupCodeError } from "../errors";

type Step = "secret" | "confirm" | "done";

interface Props {
  token: string;
  onDone: () => void;
}

export function InviteScreen({ token, onDone }: Props) {
  const [step, setStep] = useState<Step>("secret");
  const [secret, setSecret] = useState("");
  const [formatted, setFormatted] = useState("");
  const [qrUrl, setQrUrl] = useState("");
  const [values, setValues] = useState<ConfirmValues>(createEmptyConfirm());
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);
  const [emailPending, setEmailPending] = useState(false);
  const [error, setError] = useState("");
  const [errorField, setErrorField] = useState<ConfirmField>(null);
  const [loading, setLoading] = useState(false);
  const [invalid, setInvalid] = useState(false);
  const loadingRef = useRef(false);
  loadingRef.current = loading;
  const valuesRef = useRef(values);
  valuesRef.current = values;

  useEffect(() => {
    api("GET", `/api/invite/secret?token=${encodeURIComponent(token)}`, undefined, false).then(data => {
      if (data.error) {
        setInvalid(true);
        return;
      }
      setSecret(data.secret as string);
      setFormatted(data.formatted as string);
      setQrUrl(data.qrDataUrl as string);
    });
  }, [token]);

  async function submitAccept(code = valuesRef.current.totpCode) {
    if (loadingRef.current) return;
    const v = { ...valuesRef.current, totpCode: code };
    const bad = validateConfirm(v);
    if (bad) {
      setError(bad.error);
      setErrorField(bad.field);
      return;
    }
    setError("");
    setErrorField(null);
    setLoading(true);
    try {
      const data = await api("POST", "/api/invite/accept", {
        token,
        username: v.username.trim(),
        email: v.email.trim(),
        password: v.password,
        totpCode: code,
      }, false);
      if (data.error) {
        if (/invalid or expired invite/i.test(data.error as string)) {
          setInvalid(true);
          return;
        }
        setError(mapSetupCodeError(data.error as string));
        setErrorField(/totp code/i.test(data.error as string) ? "totp" : null);
        return;
      }
      setRecoveryCodes(data.recoveryCodes as string[]);
      setEmailPending(data.emailPending === true);
      setStep("done");
    } finally {
      setLoading(false);
    }
  }

  function changeValues(v: ConfirmValues) {
    setValues(v);
    if (v.totpCode.length === 6 && !loadingRef.current) {
      const ready = v.username.trim() && v.password.length >= 12 && v.password === v.password2;
      if (ready) void submitAccept(v.totpCode);
    }
  }

  if (invalid) {
    const plate = (
      <Doorplate
        title="This invite link doesn’t work"
        lede="Invite links expire after 48 hours and work once. Ask the admin who invited you to make a new one."
      />
    );
    const card = (
      <>
        <Alert kind="danger" id="form-alert">Invalid or expired invite.</Alert>
        <p className="sub">If you already have an account on this Pi, you can sign in instead.</p>
        <button type="button" className="btn btn-primary btn-full" onClick={onDone}>Go to sign in</button>
      </>
    );
    return (
      <AuthShell documentTitle="Join the homelab" plate={plate} card={card} cardLabel="Invite link" />
    );
  }

  const plate = (
    <Doorplate
      title="Join the homelab"
      lede="An admin invited you to join this Pi. Connect an authenticator app, pick your username and password, and save your recovery codes."
    />
  );

  let card: React.ReactNode;
  if (step === "done") {
    card = (
      <DoneStep
        codes={recoveryCodes}
        email={emailPending ? values.email.trim() : ""}
        onDone={onDone}
      />
    );
  } else if (step === "confirm") {
    card = (
      <ConfirmStep
        kind="invite"
        values={values}
        onChange={changeValues}
        error={error}
        errorField={errorField}
        loading={loading}
        onBack={() => { setError(""); setErrorField(null); setStep("secret"); }}
        onSubmit={() => { void submitAccept(); }}
      />
    );
  } else {
    card = (
      <QrStep
        formatted={formatted}
        secret={secret}
        qrUrl={qrUrl}
        onNext={() => setStep("confirm")}
      />
    );
  }

  return (
    <AuthShell
      documentTitle="Join the homelab"
      plate={plate}
      card={card}
      cardLabel="Create your account"
    />
  );
}
