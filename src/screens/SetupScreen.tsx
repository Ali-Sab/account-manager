import { useEffect, useRef, useState } from "react";
import { api } from "../api";
import { useAuth } from "../context/AuthContext";
import { AuthShell, Doorplate } from "../components/AuthShell";
import {
  ConfirmField, ConfirmStep, ConfirmValues, DoneStep, QrStep,
  createEmptyConfirm, validateConfirm,
} from "../components/Wizard";
import { mapSetupCodeError } from "../errors";

type Step = "secret" | "confirm" | "done";

export function SetupScreen() {
  const { reboot } = useAuth();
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
  const submittingRef = useRef(false);
  const loadingRef = useRef(false);
  loadingRef.current = loading;
  const valuesRef = useRef(values);
  valuesRef.current = values;
  const stepRef = useRef(step);
  stepRef.current = step;

  useEffect(() => {
    api("GET", "/api/setup/secret", undefined, false).then(data => {
      if (data.secret) {
        setSecret(data.secret as string);
        setFormatted(data.formatted as string);
        setQrUrl(data.qrDataUrl as string);
      }
    });
  }, []);

  async function submitSetup(code = valuesRef.current.totpCode) {
    if (submittingRef.current) return;
    const v = { ...valuesRef.current, totpCode: code };
    const invalid = validateConfirm(v);
    if (invalid) {
      setError(invalid.error);
      setErrorField(invalid.field);
      return;
    }
    setError("");
    setErrorField(null);
    submittingRef.current = true;
    setLoading(true);
    try {
      const data = await api("POST", "/api/setup", {
        username: v.username.trim(), email: v.email.trim(), password: v.password, totpCode: code,
      }, false);
      if (data.error) {
        setError(mapSetupCodeError(data.error as string));
        setErrorField(/totp code/i.test(data.error as string) ? "totp" : null);
        return;
      }
      setRecoveryCodes(data.recoveryCodes as string[]);
      setEmailPending(data.emailPending === true);
      setStep("done");
    } finally {
      submittingRef.current = false;
      setLoading(false);
    }
  }

  function changeValues(v: ConfirmValues) {
    setValues(v);
    if (v.totpCode.length === 6 && !loadingRef.current) {
      const ready = v.username.trim() && v.password.length >= 12 && v.password === v.password2;
      if (ready) {
        void submitSetup(v.totpCode);
      }
    }
  }

  const plate = (
    <Doorplate
      title="Set up your homelab"
      lede="This Pi has no account yet — you’ll be the admin. Connect an authenticator app, create your sign-in, and save your recovery codes."
    />
  );

  let card: React.ReactNode;
  if (step === "done") {
    card = (
      <DoneStep
        codes={recoveryCodes}
        email={emailPending ? values.email.trim() : ""}
        onDone={reboot}
      />
    );
  } else if (step === "confirm") {
    card = (
      <ConfirmStep
        kind="setup"
        values={values}
        onChange={changeValues}
        error={error}
        errorField={errorField}
        loading={loading}
        onBack={() => { setError(""); setErrorField(null); setStep("secret"); }}
        onSubmit={() => { void submitSetup(); }}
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
      documentTitle="Set up — Homelab"
      plate={plate}
      card={card}
      cardLabel="Set up your account"
    />
  );
}
