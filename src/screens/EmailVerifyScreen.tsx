import { useEffect, useState } from "react";
import { api } from "../api";
import { AuthShell, Doorplate } from "../components/AuthShell";
import { Alert, LoadBar } from "../components/ui";

interface Props {
  token: string;
  onDone: () => void;
}

export function EmailVerifyScreen({ token, onDone }: Props) {
  const [status, setStatus] = useState<"loading" | "ok" | "error">("loading");
  const [email, setEmail] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    api("GET", `/api/auth/email/verify?token=${encodeURIComponent(token)}`, undefined, false).then(data => {
      if (data.error) {
        setError(data.error as string);
        setStatus("error");
      } else {
        setEmail(data.email as string);
        setStatus("ok");
      }
    });
  }, [token]);

  const plate = (
    <Doorplate
      title="Confirm your email"
      lede="One click adds your email address to your account. It is used only for password reset links."
    />
  );

  let card: React.ReactNode;
  if (status === "loading") {
    card = (
      <div role="status" aria-live="polite">
        <h2>Checking your link…</h2>
        <p className="sub">This takes a second.</p>
        <LoadBar />
      </div>
    );
  } else if (status === "error") {
    card = (
      <>
        <h2>This link didn’t work</h2>
        <Alert kind="danger" id="form-alert">{error}</Alert>
        <p className="sub">You can send a new link from Account Settings.</p>
        <button type="button" className="btn btn-primary btn-full" onClick={onDone}>Continue to account</button>
      </>
    );
  } else {
    card = (
      <>
        <Alert kind="ok">Email verified</Alert>
        <h2>{email}</h2>
        <p className="sub">This address is now on your account. Password reset links will go here.</p>
        <button type="button" className="btn btn-primary btn-full" onClick={onDone}>Continue to account</button>
      </>
    );
  }

  return (
    <AuthShell documentTitle="Confirm email — Homelab" plate={plate} card={card} cardLabel="Email verification" />
  );
}
