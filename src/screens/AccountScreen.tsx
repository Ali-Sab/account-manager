import { ReactNode, useEffect, useRef, useState } from "react";
import { api } from "../api";
import { useAuth } from "../context/AuthContext";
import { Shell } from "../components/AuthShell";
import { Field } from "../components/Field";
import { Alert, Badge, Codes, CopyButton, Meter } from "../components/ui";
import { IconChevron } from "../components/icons";
import { isTransportMessage } from "../errors";

function b64urlToBuffer(b64: string): ArrayBuffer {
  const b64std = b64.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(b64.length / 4) * 4, "=");
  const bin = atob(b64std);
  const buf = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
  return buf.buffer;
}

function bufferToB64url(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}

function formatDate(value: string | number): string {
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return String(value);
  return d.toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric" });
}

function shortHost(): string {
  try { return window.location.hostname.split(".")[0] || window.location.hostname; } catch { return ""; }
}

interface Passkey {
  credentialId: string;
  deviceName: string;
  createdAt: string;
}

interface UserEntry {
  username: string;
  isAdmin: boolean;
  createdAt: number;
}

interface ConnectedApp {
  clientId: string;
  name: string;
  redirectUri: string;
  grantedAt: string;
  lastUsedAt: string | null;
  remember: boolean;
}

function Section({
  id, title, meta, desc, cls, busy, children, foot,
}: {
  id: string;
  title: ReactNode;
  meta?: ReactNode;
  desc?: ReactNode;
  cls?: string;
  busy?: boolean;
  children?: ReactNode;
  foot?: ReactNode;
}) {
  return (
    <section
      className={`sec panel${cls ? " " + cls : ""}`}
      id={`sec-${id}`}
      aria-labelledby={`h-${id}`}
      aria-busy={busy ? "true" : undefined}
    >
      <div className="sec-head">
        <h2 id={`h-${id}`}>{title}</h2>
        {meta && <span className="sec-meta">{meta}</span>}
      </div>
      {desc && <div className="sec-desc">{desc}</div>}
      <div className="sec-body">{children}</div>
      {foot && <div className="sec-foot">{foot}</div>}
    </section>
  );
}

const SEC_CLI = "docker compose exec account-manager /app/account-manager rotate-keys";

function CliNote() {
  return (
    <div className="cli">
      <p className="cli-label">Terminal fallback:</p>
      <div className="cli-row">
        <code className="cli-code">{SEC_CLI}</code>
        <CopyButton text={SEC_CLI} label="Copy" />
      </div>
    </div>
  );
}

export function AccountScreen() {
  const { logout, emergencyLogout } = useAuth();

  const [loading, setLoading] = useState(true);
  const [loadFailed, setLoadFailed] = useState(false);

  const [passkeys, setPasskeys] = useState<Passkey[]>([]);
  const [recoveryCount, setRecoveryCount] = useState<number | null>(null);
  const [isAdmin, setIsAdmin] = useState(false);
  const [currentUsername, setCurrentUsername] = useState("");
  const [users, setUsers] = useState<UserEntry[]>([]);
  const [inviteURL, setInviteURL] = useState("");
  const [inviteError, setInviteError] = useState("");
  const [currentEmail, setCurrentEmail] = useState("");
  const [editingEmail, setEditingEmail] = useState(false);
  const [emailInput, setEmailInput] = useState("");
  const [emailError, setEmailError] = useState("");
  const [emailRemoved, setEmailRemoved] = useState(false);
  const [pendingEmail, setPendingEmail] = useState("");
  const [emailResendState, setEmailResendState] = useState<"idle" | "sending" | "sent" | "error">("idle");
  const [resendLeft, setResendLeft] = useState(0);

  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [newPassword2, setNewPassword2] = useState("");
  const [pwError, setPwError] = useState("");
  const [pwErrorField, setPwErrorField] = useState<string | null>(null);
  const [pwSuccess, setPwSuccess] = useState("");
  const [pwCodes, setPwCodes] = useState<string[]>([]);
  const [pwLoading, setPwLoading] = useState(false);

  const [addingPasskey, setAddingPasskey] = useState(false);
  const [passkeyError, setPasskeyError] = useState("");
  const [pkErrorField, setPkErrorField] = useState<"add" | "rename" | null>(null);
  const [pkAddName, setPkAddName] = useState("");
  const [confirmRemovePasskey, setConfirmRemovePasskey] = useState<string | null>(null);
  const [renameId, setRenameId] = useState<string | null>(null);
  const [renameValue, setRenameValue] = useState("");
  const [renameSaving, setRenameSaving] = useState(false);

  const [apps, setApps] = useState<ConnectedApp[]>([]);
  const [appsError, setAppsError] = useState("");
  const [appsLoading, setAppsLoading] = useState(false);
  const [confirmRevokeApp, setConfirmRevokeApp] = useState<string | null>(null);
  const [appsAlert, setAppsAlert] = useState<{ kind: "ok" | "danger"; text: string } | null>(null);

  const [confirmDeleteUser, setConfirmDeleteUser] = useState<string | null>(null);
  const [userError, setUserError] = useState("");
  const [confirmRegen, setConfirmRegen] = useState(false);
  const [regenCodes, setRegenCodes] = useState<string[]>([]);
  const [regenError, setRegenError] = useState("");

  const [confirmDeleteSelf, setConfirmDeleteSelf] = useState(false);
  const [deletePassword, setDeletePassword] = useState("");
  const [deleteError, setDeleteError] = useState("");
  const [deleteLoading, setDeleteLoading] = useState(false);

  const [secConfirm, setSecConfirm] = useState(false);
  const [secPassword, setSecPassword] = useState("");
  const [secError, setSecError] = useState("");
  const [secLoading, setSecLoading] = useState(false);

  const pwCurrentRef = useRef<HTMLInputElement>(null);
  const pwNewRef = useRef<HTMLInputElement>(null);
  const pwNew2Ref = useRef<HTMLInputElement>(null);
  const inviteUrlRef = useRef<HTMLElement>(null);
  const deletePwRef = useRef<HTMLInputElement>(null);
  const pkAddNameRef = useRef<HTMLInputElement>(null);
  const pkRenameRef = useRef<HTMLInputElement>(null);
  const secPwRef = useRef<HTMLInputElement>(null);
  const secAskRef = useRef<HTMLButtonElement>(null);

  useEffect(() => { void loadData(); }, []); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (inviteURL) inviteUrlRef.current?.focus();
  }, [inviteURL]);

  useEffect(() => {
    if (renameId) {
      requestAnimationFrame(() => {
        pkRenameRef.current?.focus();
        pkRenameRef.current?.select();
      });
    }
  }, [renameId]);

  useEffect(() => {
    if (resendLeft <= 0) return;
    const t = window.setTimeout(() => setResendLeft(n => (n > 0 ? n - 1 : 0)), 1000);
    return () => window.clearTimeout(t);
  }, [resendLeft]);

  useEffect(() => {
    if (secConfirm) requestAnimationFrame(() => secPwRef.current?.focus());
  }, [secConfirm]);

  useEffect(() => {
    if (!secConfirm) return;
    function onKey(e: KeyboardEvent) {
      if (e.key === "Escape" && !secLoading) {
        e.preventDefault();
        setSecConfirm(false);
        setSecError("");
        setSecPassword("");
        requestAnimationFrame(() => secAskRef.current?.focus());
      }
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [secConfirm, secLoading]);

  async function loadData() {
    setLoading(true);
    setLoadFailed(false);
    const [pkData, rcData, meData, pendingData, appsData] = await Promise.all([
      api("GET", "/api/webauthn/credentials"),
      api("GET", "/api/auth/recovery-codes/count"),
      api("GET", "/api/auth/me"),
      api("GET", "/api/auth/email/pending"),
      api("GET", "/api/account/apps"),
    ]);
    if (
      meData.error || typeof meData.username !== "string" ||
      !Array.isArray(pkData) || typeof rcData.remaining !== "number" ||
      (pendingData && (pendingData as { error?: string }).error)
    ) {
      setLoadFailed(true);
      setLoading(false);
      return;
    }
    if (Array.isArray(pkData)) setPasskeys(pkData as unknown as Passkey[]);
    if (typeof rcData.remaining === "number") setRecoveryCount(rcData.remaining);
    if (Array.isArray(appsData.apps)) {
      setApps(appsData.apps as unknown as ConnectedApp[]);
      setAppsError("");
    } else {
      setAppsError("Can’t load your connected apps. Check your connection and try again.");
    }
    setCurrentUsername(meData.username);
    setCurrentEmail(typeof meData.email === "string" ? meData.email : "");
    setPendingEmail(typeof pendingData.email === "string" ? pendingData.email : "");
    const admin = meData.isAdmin === true;
    setIsAdmin(admin);
    if (admin) {
      const usersData = await api("GET", "/api/admin/users");
      if (Array.isArray(usersData)) setUsers(usersData as unknown as UserEntry[]);
      else setUserError(typeof usersData.error === "string" ? usersData.error : "");
    }
    setLoading(false);
  }

  async function removePasskey(id: string) {
    setPasskeyError("");
    setPkErrorField(null);
    const data = await api("DELETE", `/api/webauthn/credentials/${encodeURIComponent(id)}`);
    if (data.error) { setPasskeyError(data.error as string); return; }
    setPasskeys(ps => ps.filter(p => p.credentialId !== id));
    setConfirmRemovePasskey(null);
  }

  function runeCount(v: string): number {
    return Array.from(v).length;
  }

  function submitPasskeyAdd() {
    setPasskeyError("");
    setPkErrorField(null);
    const name = pkAddName.trim();
    if (runeCount(name) > 40) {
      setPasskeyError("That name is too long. Use 40 characters or fewer.");
      setPkErrorField("add");
      requestAnimationFrame(() => pkAddNameRef.current?.focus());
      return;
    }
    void addPasskey(name);
  }

  async function addPasskey(name: string) {
    setPasskeyError("");
    setPkErrorField(null);
    setAddingPasskey(true);
    try {
      const opts = await api("POST", "/api/webauthn/add-device/start");
      if (opts.error) { setPasskeyError(opts.error as string); return; }

      const pk = (opts as unknown as { publicKey: Record<string, unknown> }).publicKey;
      const createOpts: PublicKeyCredentialCreationOptions = {
        ...(pk as unknown as PublicKeyCredentialCreationOptions),
        challenge: b64urlToBuffer(pk.challenge as string),
        user: {
          ...(pk.user as PublicKeyCredentialUserEntity),
          id: b64urlToBuffer((pk.user as Record<string, string>).id),
        },
        excludeCredentials: ((pk.excludeCredentials ?? []) as Array<{ type: string; id: string }>).map(c => ({
          type: c.type as PublicKeyCredentialType,
          id: b64urlToBuffer(c.id),
        })),
      };

      const cred = await navigator.credentials.create({ publicKey: createOpts }) as PublicKeyCredential | null;
      if (!cred) { setPasskeyError("Passkey creation cancelled"); return; }

      const attestation = cred.response as AuthenticatorAttestationResponse;
      const body = {
        id: cred.id,
        rawId: bufferToB64url(cred.rawId),
        type: cred.type,
        response: {
          clientDataJSON: bufferToB64url(attestation.clientDataJSON),
          attestationObject: bufferToB64url(attestation.attestationObject),
        },
      };

      const result = await api("POST", "/api/webauthn/add-device/finish", name ? { ...body, name } : body);
      if (result.error) {
        const msg = result.error as string;
        setPasskeyError(msg);
        if (msg === "That name is too long. Use 40 characters or fewer.") {
          setPkErrorField("add");
          requestAnimationFrame(() => pkAddNameRef.current?.focus());
        }
        return;
      }
      const pkData = await api("GET", "/api/webauthn/credentials");
      if (Array.isArray(pkData)) setPasskeys(pkData as unknown as Passkey[]);
      setPkAddName("");
    } catch (e) {
      const err = e as { name?: string; message?: string };
      if (err.name === "NotAllowedError") {
        setPasskeyError("Passkey creation was cancelled.");
      } else {
        setPasskeyError(err.message || "Passkey registration failed");
      }
    } finally {
      setAddingPasskey(false);
    }
  }

  function openRename(pk: Passkey) {
    setRenameId(pk.credentialId);
    setRenameValue(pk.deviceName);
    setPasskeyError("");
    setPkErrorField(null);
    setConfirmRemovePasskey(null);
  }

  function cancelRename() {
    setRenameId(null);
    setRenameValue("");
    setPasskeyError("");
    setPkErrorField(null);
  }

  async function submitRename(id: string) {
    setPasskeyError("");
    setPkErrorField(null);
    const name = renameValue.trim();
    if (!name) {
      setPasskeyError("Enter a name for this passkey.");
      setPkErrorField("rename");
      requestAnimationFrame(() => pkRenameRef.current?.focus());
      return;
    }
    if (runeCount(name) > 40) {
      setPasskeyError("That name is too long. Use 40 characters or fewer.");
      setPkErrorField("rename");
      requestAnimationFrame(() => pkRenameRef.current?.focus());
      return;
    }
    setRenameSaving(true);
    try {
      const data = await api("PATCH", `/api/webauthn/credentials/${encodeURIComponent(id)}`, { name });
      if (data.error) {
        const raw = data.error as string;
        setPasskeyError(raw === "Passkey not found" ? "That passkey no longer exists. Reload the page." : raw);
        setPkErrorField("rename");
        requestAnimationFrame(() => pkRenameRef.current?.focus());
        return;
      }
      setPasskeys(ps => ps.map(p => (p.credentialId === id ? { ...p, deviceName: name } : p)));
      cancelRename();
    } finally {
      setRenameSaving(false);
    }
  }

  async function loadApps() {
    setAppsLoading(true);
    setAppsError("");
    const data = await api("GET", "/api/account/apps");
    if (Array.isArray(data.apps)) {
      setApps(data.apps as unknown as ConnectedApp[]);
    } else {
      setAppsError("Can’t load your connected apps. Check your connection and try again.");
    }
    setAppsLoading(false);
  }

  async function revokeApp(app: ConnectedApp) {
    setAppsAlert(null);
    const data = await api("DELETE", `/api/account/apps/${encodeURIComponent(app.clientId)}`);
    if (data.error) {
      const raw = typeof data.error === "string" ? data.error : "";
      const text = !raw || isTransportMessage(raw) || /^failed to revoke access$/i.test(raw)
        ? "That didn’t go through. Try again."
        : raw;
      setAppsAlert({ kind: "danger", text });
      setConfirmRevokeApp(null);
      return;
    }
    setApps(as => as.filter(a => a.clientId !== app.clientId));
    setConfirmRevokeApp(null);
    setAppsAlert({ kind: "ok", text: `Access revoked for ${app.name}. It can no longer get new access.` });
  }

  async function changePassword() {
    setPwError("");
    setPwErrorField(null);
    setPwSuccess("");
    setPwCodes([]);
    if (!currentPassword) { setPwError("Enter your current password."); setPwErrorField("current"); pwCurrentRef.current?.focus(); return; }
    if (newPassword.length < 12) { setPwError("Your new password needs at least 12 characters."); setPwErrorField("pwNew"); pwNewRef.current?.focus(); return; }
    if (newPassword !== newPassword2) { setPwError("Passwords don’t match."); setPwErrorField("pwNew2"); pwNew2Ref.current?.focus(); return; }
    setPwLoading(true);
    try {
      const data = await api("POST", "/api/auth/change-password", { currentPassword, newPassword });
      if (data.error) { setPwError(data.error as string); return; }
      setPwSuccess("Password changed. Your recovery codes were replaced:");
      setPwCodes(data.recoveryCodes as string[]);
      setCurrentPassword(""); setNewPassword(""); setNewPassword2("");
    } finally {
      setPwLoading(false);
    }
  }

  async function regenerateRecoveryCodes() {
    setRegenError("");
    const data = await api("POST", "/api/auth/recovery-codes/regenerate");
    if (data.error) { setRegenError(data.error as string); setConfirmRegen(false); return; }
    setRegenCodes(data.recoveryCodes as string[]);
    setRecoveryCount(8);
    setConfirmRegen(false);
  }

  async function saveEmail() {
    setEmailError("");
    setEmailRemoved(false);
    const em = emailInput.trim();
    const data = await api("PUT", "/api/auth/email", { email: em });
    if (data.error) { setEmailError(data.error as string); return; }
    setEditingEmail(false);
    setEmailResendState("idle");
    setResendLeft(0);
    if (data.pending) {
      setPendingEmail(em);
    } else {
      setCurrentEmail("");
      setPendingEmail("");
      setEmailRemoved(true);
    }
  }

  async function cancelPendingEmail() {
    setEmailError("");
    const data = await api("DELETE", "/api/auth/email/pending");
    if (data.error) { setEmailError(data.error as string); return; }
    setPendingEmail("");
    setEmailResendState("idle");
    setResendLeft(0);
  }

  async function resendVerification() {
    if (!pendingEmail || emailResendState === "sending" || resendLeft > 0) return;
    setEmailError("");
    setEmailResendState("sending");
    const data = await api("PUT", "/api/auth/email", { email: pendingEmail });
    if (data.error) {
      setEmailResendState("error");
      setEmailError("We couldn’t send the link. Try again in a moment.");
      return;
    }
    setEmailResendState("sent");
    setResendLeft(30);
  }

  async function deleteUser(username: string) {
    setUserError("");
    const data = await api("DELETE", `/api/admin/users/${encodeURIComponent(username)}`);
    if (data.error) { setUserError(data.error as string); setConfirmDeleteUser(null); return; }
    setUsers(us => us.filter(u => u.username !== username));
    setConfirmDeleteUser(null);
  }

  async function deleteSelfAccount() {
    setDeleteError("");
    if (!deletePassword) {
      setDeleteError("Enter your password to confirm.");
      deletePwRef.current?.focus();
      return;
    }
    setDeleteLoading(true);
    try {
      const data = await api("DELETE", "/api/auth/account", { password: deletePassword });
      if (data.error) { setDeleteError(data.error as string); return; }
      void logout();
    } finally {
      setDeleteLoading(false);
    }
  }

  async function generateInvite() {
    setInviteError("");
    setInviteURL("");
    const data = await api("POST", "/api/admin/invite");
    if (data.error) { setInviteError(data.error as string); return; }
    setInviteURL(data.url as string);
  }

  function openSecurityConfirm() {
    setSecConfirm(true);
    setSecPassword("");
    setSecError("");
  }

  function closeSecurityConfirm(returnFocus: boolean) {
    if (secLoading) return;
    setSecConfirm(false);
    setSecError("");
    setSecPassword("");
    if (returnFocus) requestAnimationFrame(() => secAskRef.current?.focus());
  }

  async function signOutEveryone() {
    setSecError("");
    if (!secPassword) {
      setSecError("Enter your password to confirm.");
      requestAnimationFrame(() => secPwRef.current?.focus());
      return;
    }
    setSecLoading(true);
    try {
      const data = await api("POST", "/api/admin/rotate-signing-key", { password: secPassword });
      if (data.error) {
        const raw = typeof data.error === "string" ? data.error : "";
        if (/incorrect password/i.test(raw)) {
          setSecError("Incorrect password. Check it and try again.");
        } else if (/enter your password/i.test(raw)) {
          setSecError("Enter your password to confirm.");
        } else {
          setSecError("That didn’t work. Nothing was changed. Try again.");
        }
        requestAnimationFrame(() => secPwRef.current?.focus());
        return;
      }
      emergencyLogout();
    } catch {
      setSecError("That didn’t work. Nothing was changed. Try again.");
      requestAnimationFrame(() => secPwRef.current?.focus());
    } finally {
      setSecLoading(false);
    }
  }

  function finishEmailEdit() {
    setEditingEmail(false);
    setEmailError("");
  }

  const host = shortHost();
  const left = recoveryCount ?? 0;
  const leftClass = left === 0 ? "bad" : left <= 2 ? "warn" : "ok";
  const emailValue = pendingEmail ? `${pendingEmail} (unverified)` : (currentEmail || "Not set");
  const emailClass = (currentEmail || pendingEmail) ? (pendingEmail ? "warn" : "ok") : "warn";

  const ways = (
    <section className="ways panel" aria-labelledby="ways-h">
      <h2 id="ways-h">Ways in</h2>
      <p className="ways-sub">How you can get into your account.</p>
      {[
        { id: "passkeys", label: "Passkey", value: passkeys.length ? `${passkeys.length} added` : "None yet", cls: passkeys.length ? "ok" : "warn" },
        { id: "password", label: "Password", value: "Set", cls: "ok" },
        { id: "recovery", label: "Recovery codes", value: `${left} of 8 left`, cls: leftClass },
        { id: "email", label: "Email", value: emailValue, cls: emailClass },
      ].map(r => (
        <a className="way" key={r.id} href={`#sec-${r.id}`} aria-label={`${r.label}: ${r.value}. Go to ${r.label}`}>
          <span className={`dot ${r.cls}`} aria-hidden="true" />
          <span>
            <span className="wl">{r.label}</span>
            <span className="wv">{r.value}</span>
          </span>
          <span className="wa" aria-hidden="true"><IconChevron /></span>
        </a>
      ))}
    </section>
  );

  const passkeysSection = (
    <Section
      id="passkeys"
      title="Passkeys"
      meta={`${passkeys.length} ${passkeys.length === 1 ? "passkey" : "passkeys"}`}
      desc="A passkey lets you sign in with your fingerprint, face, screen lock or a security key — no password to type."
      foot={
        <>
          <form className="pk-add" onSubmit={e => { e.preventDefault(); submitPasskeyAdd(); }} noValidate>
            <Field
              id="pkAddName" label="Passkey name" opt="(optional)" value={pkAddName}
              onChange={setPkAddName} maxLength={40} placeholder="e.g. This iPhone"
              autoComplete="off" autoCapitalize="sentences" enterKeyHint="done"
              invalid={pkErrorField === "add"} alertId="pk-alert" inputRef={pkAddNameRef}
            />
            <button
              type="submit" className="btn btn-quiet"
              disabled={addingPasskey} aria-busy={addingPasskey ? "true" : undefined}
            >
              {addingPasskey ? "Adding…" : "Add a passkey"}
            </button>
          </form>
          {addingPasskey && <p className="hint pk-add-hint">Finish the prompt from your browser or security key.</p>}
        </>
      }
    >
      {passkeyError && <Alert kind="danger" id="pk-alert">{passkeyError}</Alert>}
      {passkeys.length === 0 ? (
        <p className="sec-desc" style={{ marginBottom: 0 }}>
          No passkeys yet. Add one to sign in with your fingerprint, face or screen lock instead of your password.
        </p>
      ) : (
        <div className="rowlist">
          {passkeys.map(pk => {
            const confirming = confirmRemovePasskey === pk.credentialId;
            const renaming = renameId === pk.credentialId;
            const lastOne = passkeys.length === 1;
            if (renaming) {
              return (
                <div className="rowitem pk-renaming" key={pk.credentialId}>
                  <form className="pk-rename" onSubmit={e => { e.preventDefault(); void submitRename(pk.credentialId); }} noValidate>
                    <Field
                      id="pkName" label="Passkey name" value={renameValue} onChange={setRenameValue}
                      maxLength={40} autoComplete="off" autoCapitalize="sentences" enterKeyHint="done"
                      invalid={pkErrorField === "rename"} alertId="pk-alert" inputRef={pkRenameRef}
                      onKeyDown={e => { if (e.key === "Escape") { e.preventDefault(); cancelRename(); } }}
                    />
                    <div className="btn-row pk-rename-actions">
                      <button type="submit" className="btn btn-primary btn-sm" disabled={renameSaving} aria-busy={renameSaving ? "true" : undefined}>
                        Save
                      </button>
                      <button type="button" className="btn btn-quiet btn-sm" onClick={cancelRename}>Cancel</button>
                    </div>
                  </form>
                  <div className="rmeta">Added {formatDate(pk.createdAt)}</div>
                </div>
              );
            }
            return (
              <div key={pk.credentialId}>
                <div className="rowitem">
                  <div className="rowmain">
                    <div className="rtitle">{pk.deviceName}</div>
                    <div className="rmeta">Added {formatDate(pk.createdAt)}</div>
                  </div>
                  {!confirming && (
                    <div className="ractions">
                      <button
                        type="button" className="btn btn-ghost btn-sm"
                        aria-label={`Rename ${pk.deviceName}`}
                        onClick={() => openRename(pk)}
                      >
                        Rename
                      </button>
                      <button
                        type="button" className="btn btn-ghost-danger btn-sm"
                        aria-label={`Remove ${pk.deviceName}`}
                        onClick={() => { setConfirmRemovePasskey(pk.credentialId); setPasskeyError(""); setPkErrorField(null); }}
                      >
                        Remove
                      </button>
                    </div>
                  )}
                </div>
                {confirming && (
                  <div className="confirm" role="group" aria-label="Confirm remove passkey">
                    <span className="ctext">
                      <strong>Remove {pk.deviceName}?</strong>{" "}
                      {lastOne
                        ? "It is your only passkey — you can still sign in with your password."
                        : "You can add it again later from this page."}
                    </span>
                    <button
                      type="button" className="btn btn-danger-fill btn-sm"
                      onClick={() => { void removePasskey(pk.credentialId); }}
                    >
                      Remove passkey
                    </button>
                    <button type="button" className="btn btn-quiet btn-sm" onClick={() => setConfirmRemovePasskey(null)}>
                      Cancel
                    </button>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </Section>
  );

  const recoverySection = (
    <Section
      id="recovery"
      title="Recovery codes"
      desc={
        <>
          <Meter left={left} /> <strong>{left} of 8</strong> codes left. Each code works once — use one to sign in if you lose your authenticator app.
        </>
      }
      foot={!confirmRegen && (
        <button type="button" className="btn btn-quiet" onClick={() => { setConfirmRegen(true); setRegenError(""); }}>
          Replace codes
        </button>
      )}
    >
      {regenError && <Alert kind="danger" id="regen-alert">{regenError}</Alert>}
      {left > 0 && left <= 2 && (
        <Alert kind="warn">
          Only {left} {left === 1 ? "code" : "codes"} left. Replace them now so you don’t get locked out.
        </Alert>
      )}
      {regenCodes.length > 0 && (
        <>
          <div role="status"><Alert kind="ok">New recovery codes created. The old codes no longer work.</Alert></div>
          <Codes codes={regenCodes} title="Your new recovery codes" note="Save these now — this is the only time they are shown." />
        </>
      )}
      {confirmRegen && (
        <div className="confirm" role="group" aria-label="Confirm replace recovery codes">
          <span className="ctext"><strong>Replace all 8 codes?</strong> The codes you have now will stop working.</span>
          <button type="button" className="btn btn-danger-fill btn-sm" onClick={() => { void regenerateRecoveryCodes(); }}>
            Replace codes
          </button>
          <button type="button" className="btn btn-quiet btn-sm" onClick={() => setConfirmRegen(false)}>
            Cancel
          </button>
        </div>
      )}
    </Section>
  );

  const passwordSection = (
    <Section
      id="password"
      title="Password"
      desc="Your password works with your username and a 6-digit code from your authenticator app. Changing it replaces all of your recovery codes."
    >
      {pwError && <Alert kind="danger" id="form-alert">{pwError}</Alert>}
      {pwSuccess && (
        <>
          <div role="status"><Alert kind="ok">{pwSuccess}</Alert></div>
          {pwCodes.length > 0 && (
            <Codes codes={pwCodes} title="Your new recovery codes" note="Save these now — this is the only time they are shown." />
          )}
        </>
      )}
      <form onSubmit={e => { e.preventDefault(); void changePassword(); }} noValidate>
        <Field
          id="pwCurrent" label="Current password" type="password" reveal value={currentPassword}
          onChange={setCurrentPassword} autoComplete="current-password" enterKeyHint="next"
          invalid={pwErrorField === "current"} inputRef={pwCurrentRef}
        />
        <div className="grid2">
          <Field
            id="pwNew" label="New password" type="password" reveal value={newPassword}
            onChange={setNewPassword} autoComplete="new-password" hint="At least 12 characters."
            enterKeyHint="next" invalid={pwErrorField === "pwNew"} inputRef={pwNewRef}
          />
          <Field
            id="pwNew2" label="Confirm new password" type="password" reveal value={newPassword2}
            onChange={setNewPassword2} autoComplete="new-password" enterKeyHint="go"
            invalid={pwErrorField === "pwNew2"} inputRef={pwNew2Ref}
          />
        </div>
        <div className="btn-row mt-16">
          <button type="submit" className="btn btn-primary" disabled={pwLoading} aria-busy={pwLoading ? "true" : undefined}>
            {pwLoading ? "Changing…" : "Change password"}
          </button>
        </div>
      </form>
    </Section>
  );

  const emailSection = (
    <Section
      id="email"
      title="Email"
      desc="Used only for password reset links. Without one, a forgotten password needs an admin."
    >
      {emailError && <Alert kind="danger" id="email-alert">{emailError}</Alert>}
      {editingEmail ? (
        <form onSubmit={e => { e.preventDefault(); void saveEmail(); }} noValidate>
          <Field
            id="accountEmail" label="Email address" type="email" value={emailInput}
            onChange={setEmailInput} autoComplete="email" autoCapitalize="none"
            autoCorrect="off" spellCheck={false} hint="Used only for password reset links."
            enterKeyHint="done"
          />
          <div className="btn-row mt-12">
            <button type="submit" className="btn btn-primary btn-sm">Save email</button>
            <button type="button" className="btn btn-quiet btn-sm" onClick={finishEmailEdit}>Cancel</button>
          </div>
        </form>
      ) : pendingEmail ? (
        <>
          {emailResendState === "sent" && (
            <Alert kind="ok" id="email-alert">
              New link sent to <strong>{pendingEmail}</strong>. It expires in 24 hours and replaces the earlier link.
            </Alert>
          )}
          <div className="kv">
            <span className="val">{pendingEmail} <Badge>Unverified</Badge></span>
            <span className="ractions">
              <button
                type="button" className="btn btn-quiet btn-sm"
                onClick={() => { void resendVerification(); }}
                disabled={emailResendState === "sending" || resendLeft > 0}
                aria-busy={emailResendState === "sending" ? "true" : undefined}
              >
                {emailResendState === "sending" ? "Sending…" : resendLeft > 0 ? `Resend in ${resendLeft}s` : "Resend link"}
              </button>
              <button type="button" className="btn btn-quiet btn-sm" onClick={() => { void cancelPendingEmail(); }}>Cancel</button>
            </span>
          </div>
          <p className="hint">Verification sent — open the link in that email to confirm the address. Check the spam folder if it doesn’t arrive.</p>
        </>
      ) : (
        <>
          <div className="kv">
            <span className={`val${currentEmail ? "" : " off"}`}>{currentEmail || "No email set"}</span>
            <span className="ractions">
              <button
                type="button" className="btn btn-quiet btn-sm"
                onClick={() => { setEmailInput(currentEmail); setEditingEmail(true); setEmailError(""); setEmailRemoved(false); }}
              >
                {currentEmail ? "Change" : "Add email"}
              </button>
            </span>
          </div>
          {!currentEmail && <p className="hint">Password reset by email is off until you add one.</p>}
          {emailRemoved && (
            <div className="mt-12"><Alert kind="ok">Email removed.</Alert></div>
          )}
        </>
      )}
    </Section>
  );

  const appsSection = (
    <Section
      id="apps"
      title="Connected apps"
      meta={!appsLoading && !appsError && apps.length > 0 ? `${apps.length} ${apps.length === 1 ? "app" : "apps"}` : undefined}
      desc="Apps you allowed to use your homelab account. They can see your username and whether you’re an admin — never your password, email or passkeys."
      busy={appsLoading}
    >
      {appsAlert && (
        <Alert kind={appsAlert.kind} id="apps-alert">{appsAlert.text}</Alert>
      )}
      {appsError && (
        <>
          <Alert kind="danger" id="apps-alert">Can’t load your connected apps. Check your connection and try again.</Alert>
          <div className="btn-row">
            <button type="button" className="btn btn-quiet btn-sm" onClick={() => { void loadApps(); }}>Try again</button>
          </div>
        </>
      )}
      {!appsError && appsLoading && (
        <>
          <span className="skel skel-line w100" /><span className="skel skel-line w80" />
        </>
      )}
      {!appsError && !appsLoading && apps.length === 0 && (
        <p className="empty-line">No connected apps yet. When you allow an app to use your account, it shows up here.</p>
      )}
      {!appsError && !appsLoading && apps.length > 0 && (
        <>
          <div className="rowlist">
            {apps.map(app => {
              const confirming = confirmRevokeApp === app.clientId;
              return (
                <div key={app.clientId}>
                  <div className="rowitem">
                    <div className="rowmain">
                      <div className="rtitle">{app.name}</div>
                      <div className="rhost">{app.redirectUri}</div>
                      <div className="rmeta">
                        Allowed {formatDate(app.grantedAt)}
                        {app.lastUsedAt && (
                          <> <span className="sep">·</span> Last used {formatDate(app.lastUsedAt)}</>
                        )}
                      </div>
                      <div className="rremember">
                        {app.remember ? (
                          <>Remembered <span className="sep">·</span> skips the consent screen next time</>
                        ) : (
                          "Asks each time"
                        )}
                      </div>
                    </div>
                    {!confirming && (
                      <div className="ractions">
                        <button
                          type="button" className="btn btn-ghost-danger btn-sm"
                          aria-label={`Revoke ${app.name}`}
                          onClick={() => { setConfirmRevokeApp(app.clientId); setAppsAlert(null); }}
                        >
                          Revoke
                        </button>
                      </div>
                    )}
                  </div>
                  {confirming && (
                    <div className="confirm" role="group" aria-label={`Confirm revoke ${app.name}`}>
                      <span className="ctext">
                        <strong>Revoke {app.name}?</strong>{" "}
                        {app.name} will ask to use your account again next time you open it. Revoking doesn’t sign you out of {app.name}.
                      </span>
                      <button
                        type="button" className="btn btn-danger-fill btn-sm"
                        onClick={() => { void revokeApp(app); }}
                      >
                        Revoke access
                      </button>
                      <button type="button" className="btn btn-quiet btn-sm" onClick={() => setConfirmRevokeApp(null)}>
                        Cancel
                      </button>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
          <p className="hint sec-hint">Revoking stops new access. An app keeps any token it already has until it expires — within 15 minutes.</p>
        </>
      )}
    </Section>
  );

  const usersSection = isAdmin && (
    <Section id="users" title="Users & invites" desc="People with an account on this Pi.">
      {userError && <Alert kind="danger" id="users-alert">{userError}</Alert>}
      <div className="rowlist">
        {users.map(u => {
          const confirming = confirmDeleteUser === u.username;
          const you = u.username === currentUsername;
          return (
            <div key={u.username}>
              <div className="rowitem">
                <div className="rowmain">
                  <div className="rtitle">
                    {u.username}
                    {you && <Badge variant="you">You</Badge>}
                    {u.isAdmin && <Badge variant="solid">Admin</Badge>}
                  </div>
                  <div className="rmeta">Joined {formatDate(u.createdAt)}</div>
                </div>
                {!you && !confirming && (
                  <div className="ractions">
                    <button
                      type="button" className="btn btn-ghost-danger btn-sm"
                      aria-label={`Delete ${u.username}`}
                      onClick={() => setConfirmDeleteUser(u.username)}
                    >
                      Delete
                    </button>
                  </div>
                )}
              </div>
              {confirming && (
                <div className="confirm" role="group" aria-label="Confirm delete user">
                  <span className="ctext">
                    <strong>Delete {u.username}?</strong> Their passkeys, recovery codes, email and app access go too.
                  </span>
                  <button
                    type="button" className="btn btn-danger-fill btn-sm"
                    onClick={() => { void deleteUser(u.username); }}
                  >
                    Delete {u.username}
                  </button>
                  <button type="button" className="btn btn-quiet btn-sm" onClick={() => setConfirmDeleteUser(null)}>
                    Cancel
                  </button>
                </div>
              )}
            </div>
          );
        })}
      </div>
      <hr className="rule" />
      <h3 className="subhead">Invite someone</h3>
      <p className="sec-desc" style={{ marginBottom: 12 }}>
        New users pick their own username, password and authenticator. Invite links work once and expire after 48 hours.
      </p>
      {inviteError && <Alert kind="danger" id="invite-alert">{inviteError}</Alert>}
      {inviteURL ? (
        <div className="result-box" role="status">
          <h3>Invite link</h3>
          <p>Works once. Expires in 48 hours.</p>
          <div className="invite-url">
            <code className="url" id="inviteUrlText" tabIndex={-1} aria-label="Invite link" ref={inviteUrlRef}>
              {inviteURL}
            </code>
            <CopyButton text={inviteURL} label="Copy" />
          </div>
        </div>
      ) : (
        <button type="button" className="btn btn-quiet" onClick={() => { void generateInvite(); }}>
          Generate invite link
        </button>
      )}
    </Section>
  );

  const securitySection = isAdmin && (
    <Section
      id="security"
      title="Emergency sign-out"
      cls="danger-sec"
      desc={!secConfirm ? "Use this if you think a token or password leaked. It signs out every browser session, including yours, and stops every app token at once by rotating the server signing key. Every app must be allowed again." : undefined}
    >
      {secConfirm ? (
        <>
          <div role="group" aria-label="Confirm sign out everyone">
            {secError && <Alert kind="danger" id="security-alert">{secError}</Alert>}
            <p className="sec-desc" style={{ marginBottom: 10 }}>
              Enter your password to confirm. This signs out every session and stops every app token at once.
            </p>
            <form onSubmit={e => { e.preventDefault(); void signOutEveryone(); }} noValidate>
              <div className="inline-form">
                <Field
                  id="secPw" label="Password" type="password" reveal value={secPassword}
                  onChange={setSecPassword} autoComplete="current-password"
                  invalid={!!secError} alertId="security-alert" inputRef={secPwRef}
                />
                <button
                  type="submit" className="btn btn-danger-fill"
                  disabled={secLoading} aria-busy={secLoading ? "true" : undefined}
                >
                  {secLoading ? "Signing out everyone…" : "Sign out everyone"}
                </button>
                <button
                  type="button" className="btn btn-quiet"
                  disabled={secLoading}
                  onClick={() => closeSecurityConfirm(true)}
                >
                  Cancel
                </button>
              </div>
            </form>
          </div>
          <CliNote />
        </>
      ) : (
        <>
          <button
            type="button" className="btn btn-danger" id="secAsk" ref={secAskRef}
            onClick={openSecurityConfirm}
          >
            Sign out everyone
          </button>
          <CliNote />
        </>
      )}
    </Section>
  );

  const deleteSection = (
    <Section
      id="danger"
      title="Delete account"
      cls="danger-sec"
      desc={!confirmDeleteSelf ? `This permanently deletes ${currentUsername} with every passkey, recovery code, email and app sign-in tied to it. It can’t be undone.` : undefined}
    >
      {confirmDeleteSelf ? (
        <>
          <p className="sec-desc" style={{ marginBottom: 10 }}>
            Enter your password to confirm. This removes <strong>{currentUsername}</strong> and everything tied to it for good.
          </p>
          {deleteError && <Alert kind="danger" id="delete-alert">{deleteError}</Alert>}
          <form onSubmit={e => { e.preventDefault(); void deleteSelfAccount(); }} noValidate>
            <div className="inline-form">
              <Field
                id="delPw" label="Password" type="password" reveal value={deletePassword}
                onChange={setDeletePassword} autoComplete="current-password"
                invalid={!!deleteError} inputRef={deletePwRef} alertId="delete-alert"
              />
              <button
                type="submit" className="btn btn-danger-fill"
                disabled={deleteLoading} aria-busy={deleteLoading ? "true" : undefined}
              >
                {deleteLoading ? "Deleting…" : "Delete account for good"}
              </button>
              <button
                type="button" className="btn btn-quiet"
                onClick={() => { setConfirmDeleteSelf(false); setDeleteError(""); setDeletePassword(""); }}
              >
                Cancel
              </button>
            </div>
          </form>
        </>
      ) : (
        <button
          type="button" className="btn btn-danger"
          onClick={() => { setConfirmDeleteSelf(true); setDeleteError(""); }}
        >
          Delete account
        </button>
      )}
    </Section>
  );

  let body: ReactNode;
  if (loading) {
    body = (
      <div className="acct">
        <div className="rail">
          <section className="ways panel" role="status" aria-label="Loading your account">
            <h2>Ways in</h2>
            <p className="ways-sub">Loading your account…</p>
            <div className="ways-load">
              <span className="skel w60" /><span className="skel w40" /><span className="skel w80" /><span className="skel w60" />
            </div>
          </section>
        </div>
        <div className="maincol">
          <Section id="passkeys" title="Passkeys" busy desc="A passkey lets you sign in with your fingerprint, face, screen lock or a security key — no password to type.">
            <span className="skel skel-line w100" /><span className="skel skel-line w60" />
          </Section>
          <Section id="recovery" title="Recovery codes" busy>
            <span className="skel w80" /><span className="skel w40" />
          </Section>
          <Section id="password" title="Password" busy>
            <span className="skel skel-line w100" /><span className="skel skel-line w100" />
          </Section>
          <Section id="apps" title="Connected apps" busy>
            <span className="skel skel-line w100" /><span className="skel skel-line w80" />
          </Section>
        </div>
      </div>
    );
  } else if (loadFailed) {
    body = (
      <div className="auth" style={{ gridTemplateColumns: "minmax(0,460px)", justifyContent: "center", paddingTop: 8 }}>
        <section className="card panel" aria-label="Account error">
          <h2>Can’t load your account</h2>
          <p className="sub">The account service didn’t answer. Check your connection and try again. Nothing you changed has been lost.</p>
          <button type="button" className="btn btn-primary btn-full" onClick={() => { void loadData(); }}>Try again</button>
        </section>
      </div>
    );
  } else {
    body = (
      <>
        <div className="acct">
          <aside className="rail" aria-label="Account overview">
            {ways}
            <p className="rail-note">On a shared device? Sign out when you’re done.</p>
          </aside>
          <div className="maincol">
            {passkeysSection}
            {recoverySection}
            {passwordSection}
            {emailSection}
            {appsSection}
            {usersSection}
            {securitySection}
            {deleteSection}
          </div>
        </div>
        <footer className="foot" style={{ justifyContent: "center" }}>
          Account Manager <span className="sep">·</span> one sign-in for every app on this Pi
        </footer>
      </>
    );
  }

  return (
    <Shell title="Account — Homelab" account onSignOut={() => { void logout(); }}>
      <main id="main">
        <div className="pagehead">
          <p className="eyebrow">Account Manager</p>
          <h1 className="h1">Account</h1>
          {currentUsername && (
            <div className="subline">
              Signed in as <strong>{currentUsername}</strong>
              {isAdmin && <Badge variant="solid">Admin</Badge>}
              <span>·</span><span>{host}</span>
            </div>
          )}
        </div>
        {body}
      </main>
    </Shell>
  );
}
