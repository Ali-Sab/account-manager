# account-manager

Central SSO service for the homelab. Handles login, registration, passkeys (WebAuthn), MFA (TOTP), OAuth 2.0 authorization, JWT issuance, token refresh, and account management. Supports multiple user accounts with an admin invite flow.

All other services are OAuth relying parties — they redirect here for login and verify RS256 JWTs locally. account-manager is the only service that ever touches the private key.

---

## Repo layout

```
account-manager/
  cmd/server/main.go        — process entry point
  cmd/server/router.go      — all routes and rate limiters
  internal/
    auth/                   — JWT signing/verification, TOTP, password hashing
    config/                 — env var loading
    db/                     — SQLite schema, migrations, queries
    handler/                — HTTP handlers (auth, oauth, webauthn, setup, admin)
    keys/                   — RSA keypair generation and loading
    mailer/                 — SMTP email sending
    middleware/             — JWT auth, rate limiting, CSRF
    setup/                  — idempotent first-run init (keys, OAuth client seeding)
  src/                      — React CSR app (Vite)
    screens/
      SetupScreen.tsx       — first-run wizard
      LoginScreen.tsx       — password + TOTP login, forgot password flow
      AccountScreen.tsx     — passkey management, email, change password, recovery codes
      InviteScreen.tsx      — new user account creation via invite link
      ResetPasswordScreen.tsx — password reset via emailed link
```

---

## Environment variables

| Variable | Required | Description |
|---|---|---|
| `PORT` | No | Listen port (default: `3001`) |
| `DATA_DIR` | No | Persistent storage path (default: `./data`). Holds SQLite DB and RSA keys. |
| `JWT_ISSUER` | Yes (prod) | Issuer claim in tokens, and the base URL every OAuth discovery endpoint (`authorization_endpoint`, `token_endpoint`, `jwks_uri`, etc.) is built from by literal string concatenation — must exactly match whatever public path prefix your reverse proxy routes to this service. In the homelab-infra deployment that's `https://yourpi.yourtailnet.ts.net/accounts` (note the `/accounts` suffix — nginx proxies `/accounts/*` here). Only omit the path prefix if account-manager is exposed at its own bare origin with no reverse-proxy prefix. Reset, invite and email-verification links use the scheme and host of this value, with the path `/accounts/`. |
| `CSRF_SECRET` | Yes (prod) | Random string for CSRF token signing |
| `WEBAUTHN_RP_ID` | Yes (prod) | Relying party ID — the bare hostname, e.g. `yourpi.ts.net` |
| `WEBAUTHN_RP_NAME` | No | Human-readable name shown in passkey prompts |
| `SMTP_HOST` | No | SMTP server hostname. Leave blank to disable password reset emails. |
| `SMTP_PORT` | No | SMTP port (default: `587`) |
| `SMTP_USER` | No | SMTP username |
| `SMTP_PASS` | No | SMTP password |
| `SMTP_FROM` | No | From address for outbound email (defaults to `SMTP_USER` if blank) |
| `SMTP_TLS` | No | TLS mode: `starttls` (default, port 587), `tls` (implicit/port 465), `none` (dev only) |
| `RATE_LIMIT_MAX` | No | Per client address, per 15-minute window: max requests to sign-in routes, to `/api/auth/refresh`, and to setup and invite routes (separate budgets), and max failed client authentications on `/token` and `/api/mcp-client` (default: `20`). Wrong TOTP, recovery and password-reset codes are also limited per account, to half this value (at least 1). Failed password logins on `/api/auth/login` are locked per account after 5 failures for 24 hours (429 with `Retry-After`). Raise in dev/CI to avoid spurious 429s. |

---

## First-time setup

```bash
go build ./...
go run ./cmd/server
```

On first run the server:

1. Generates an RSA-2048 keypair at `DATA_DIR/keys/`
2. Creates the SQLite database and runs all migrations
3. Seeds one OAuth client entry per relying party service, printing the generated `client_id` and `client_secret` to stdout (the `claude-portal` client is seeded without printing; its secret is rotated by homelab-infra's `make setup-portal-sso`). Secrets are stored hashed; only the `claude-mcp` secret is kept retrievable, for the MCP settings page.

**The generated secrets are printed once only and stored as hashes — except the `claude-portal` client, which is seeded silently (homelab-infra's `make setup-portal-sso` sets its real secret).** Copy the printed ones into the corresponding env files before the process exits.

Then visit `/accounts/` to complete the setup wizard (username, optional email, password, TOTP).

**Account rules:**
- Usernames: letters, numbers, `_`, `-`, 1–32 characters
- Passwords: minimum 12 characters
- Email: optional everywhere; required only for password reset. Must be a valid `user@domain.tld` format.

---

## Account management

Users can manage their own account from **Account Settings** (the React SPA):

- Change password (requires current password)
- Add / rename / remove passkeys (WebAuthn) — optional name, default `Device <n>`
- Set, update, resend verification or cancel a pending email address
- Regenerate TOTP recovery codes
- **Connected apps** — list every app you allowed, and revoke its grant (deletes the grant, your refresh tokens for that client and unconsumed auth codes)
- **Delete account** — permanently removes the account and all associated sessions, passkeys, OAuth grants and tokens. Requires password confirmation. This cannot be undone.

Admins can delete other users via `DELETE /api/admin/users/:username`. This also clears all their sessions, passkeys, OAuth grants, OAuth tokens, and pending reset tokens.

---

## Emergency: sign out everyone (kill switch)

Use this if you think a token or password leaked. It signs out every browser session (including yours) and stops every app token at once by rotating the server signing key. Every app must be allowed again.

**From the UI (admin):** Account Settings → **Emergency sign-out** → **Sign out everyone** → enter your admin password to confirm. On success you are signed out too and land on sign-in with `Everyone is signed out. Sign in again to continue.` The panel also prints the terminal fallback command. `POST /api/admin/rotate-signing-key` is admin-only, CSRF-protected, rate-limited (3 attempts per 15 minutes per user), and requires `{ "password": "…" }`; an empty password is `400`, a wrong one is `401`, and neither changes anything.

**One-word CLI shortcut** (installed at `~/.local/bin/am-kill-switch`, wraps the Docker command):

```bash
am-kill-switch
```

**Raw command** (the authoritative path when the UI or your sign-in is unavailable; string matches the panel):

```bash
# Docker deployment
docker compose exec account-manager /app/account-manager rotate-keys

# local checkout (uses DATA_DIR / DB_PATH from the environment or .env)
go run ./cmd/server rotate-keys

# built binary
./account-manager rotate-keys
```

Both the UI and the CLI use the same steps:

- Rotate the signing key ring: a new active key is generated and the **old key is dropped immediately**, so tokens signed by it stop verifying as soon as relying parties refetch JWKS (their cache is at most 5 minutes). The old private key is discarded and `DATA_DIR/keys/retired/` is emptied.
- Clear every browser session (`refresh_tokens`), every OAuth/MCP refresh token (`oauth_refresh_tokens`), every auth code (`oauth_auth_codes`), every OAuth grant (`oauth_grants` — so every app must be allowed again), and WebAuthn challenge/session rows.
- Send best-effort back-channel logout notices (reason `global_signout`) to clients that registered one; a notify failure does not fail the kill switch.
- Write one audit log line with the admin username, new `kid` and row counts — never the password or tokens.
- The running server reloads the key files when they change, so **no restart is needed**.

`--keep-old` is only for a key-overlap window: it moves the previous public key to `DATA_DIR/keys/retired/<old-kid>.pem` (published in JWKS and accepted for verification until the next rotation or until those files are removed). **Grants, refresh tokens, auth codes and sessions are always cleared**, with or without `--keep-old`. Run `rotate-keys` without `--keep-old` later to drop the retired keys.

`rotate-keys` rejects unknown flags and extra arguments (exit code 2 with usage); `--help` / `-h` prints usage and exits 0.

---

Passkeys can be named when added: `POST /api/webauthn/add-device/finish` accepts an optional `name` field alongside the WebAuthn credential (trimmed, max 40 code points; empty or absent stores `Device <n>`).

## Password reset (SMTP)

Password reset emails require an outbound SMTP server. The simplest free option is a Gmail App Password:

1. Enable 2-Step Verification on your Google account if not already on
2. Go to **myaccount.google.com/apppasswords** and create a new app password
3. Set in your env:

```env
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=you@gmail.com
SMTP_PASS=xxxx xxxx xxxx xxxx
SMTP_FROM=you@gmail.com
```

If `SMTP_HOST` is not set, the forgot-password endpoint still returns success but no email is sent — the feature is silently disabled.

Users must have an email address set on their account (configurable in Account Settings) for the reset flow to work. Email addresses are optional; accounts without one simply can't use password reset.

Reset links expire after 1 hour. If the reset form is submitted with an invalid password or wrong TOTP code, the link remains valid and the user can try again — it is only consumed on success.

---

## Development

```bash
# Backend (rebuilds on change with Air, or just run directly)
go run ./cmd/server

# Frontend
npm run dev    # Vite dev server on :5174, proxies API to :3001
npm run build  # builds React → dist/
```

Tests:

```bash
go test ./...         # unit + integration tests
npm run test:e2e      # Playwright e2e — spins up the Go server automatically
```

---

## Token design

Tokens are RS256 JWTs signed with `DATA_DIR/keys/private.pem`.

| Audience | Issued to | Expiry | Verified by |
|---|---|---|---|
| `account-manager` | account-manager React SPA | 15 min | account-manager |
| `gamebacklog` | game-backlog service | 15 min | game-backlog |
| `service-manager` | service-manager | 15 min | service-manager |
| `chore-chart` | chore-chart | 15 min | chore-chart |
| `claude-portal` | claude-portal | 15 min | claude-portal |
| `pi-health` | pi-health | 15 min | pi-health |
| `cloud-backup` | cloud-backup web + desktop | 15 min | cloud-backup-server |
| `mcp` | Claude.ai via MCP connector | 15 min | game-backlog MCP server |

OAuth access tokens issued by `/token` to the admin user carry `"admin": true` on every audience; other users' tokens carry no `admin` claim. The flag is re-read on every refresh. Discovery lists `admin` and `uid` in `claims_supported`.

OAuth access tokens also carry `uid` (`users.id`, never reused). Password change, password reset and account deletion revoke the auth codes and refresh tokens of both `cloud-backup` clients before the change and again after it, and send their back-channel logout with reason `password_changed`, `password_reset` or `account_deleted`. The change fails (HTTP 500) if the first revoke fails. A plain sign-out deletes every client's OAuth refresh tokens except `cloud-backup-device` and sends reason `logout`. `/token` returns 500 `server_error`, not `invalid_grant`, on database errors.

Access tokens (OAuth apps and MCP clients alike) and Account Manager browser access tokens last **15 minutes**. Refresh tokens are unchanged: browser sessions last 30 days and OAuth refresh tokens 365 days (rotating on every use). A revoked grant stops new codes and refresh tokens immediately, but an access token already issued stays valid until its 15-minute expiry.

Every JWT carries a `kid` header naming the active signing key. The active key is `DATA_DIR/keys/private.pem` / `public.pem` with its id in `DATA_DIR/keys/kid` (the original key id is `account-manager-key`).

The public keys are exposed at `GET /.well-known/jwks.json` (served with `Cache-Control: public, max-age=300`), which lists the active key and any retired keys (`DATA_DIR/keys/retired/<kid>.pem`). Relying parties fetch it at startup or via the `ACCOUNT_MANAGER_PUBLIC_KEY` env var (PEM contents of `data/keys/public.pem`). Resource servers that verify through JWKS should refetch the JWKS after a key rotation (or restart with the new key, or wait out the five-minute cache); tokens signed by the old key verify only while that key is still in the JWKS.

---

## OAuth 2.0 endpoints

| Endpoint | Description |
|---|---|
| `GET /authorize` | Authorization endpoint — redirects to the SPA handoff (`/accounts/?return_to=…`) when signed out; renders the consent page when signed in with no remembered grant; auto-issues a code for a remembered grant; `decision=deny` returns `error=access_denied` |
| `POST /authorize` | Consent submission (`decision=allow\|deny`, `remember=1`) — requires CSRF; `allow` without a session redirects to the SPA handoff with `expired=1` |
| `GET /api/oauth/client?client_id=…&redirect_uri=…` | Public, rate-limited, validated client details for the SPA handoff plate |
| `POST /token` | Token endpoint — auth code or refresh token grant |
| `GET /api/account/apps` | Signed-in list of the caller's connected apps (grants joined with client name and first redirect URI) |
| `DELETE /api/account/apps/{clientId}` | Revoke a grant: deletes the grant, the caller's refresh tokens for that client and unconsumed auth codes (idempotent) |
| `PATCH /api/webauthn/credentials/{id}` | Rename one of the caller's passkeys (`{ "name": "…" }`, trimmed, 1–40 code points) |
| `POST /api/admin/rotate-signing-key` | Emergency sign-out: admin password confirm, rotate signing key (drop old), clear sessions/refresh tokens/codes/grants (`{ "password": "…" }` → `200 {"ok": true}`, `Cache-Control: no-store`) |
| `GET /logout?post_logout_redirect_uri=…` | Ends the session; redirects straight back for a same-host `/accounts/authorize` URL (consent “Use a different account”), or shows the confirmation page for a registered client origin |
| `GET /.well-known/jwks.json` | Active and retired public keys as JWKS |
| `GET /.well-known/oauth-authorization-server` | Discovery document |

Supports PKCE (`code_challenge_method=S256`) and `client_secret_post` at the token endpoint.

Consent grants are stored in `oauth_grants` (`username`, `client_id`, `granted_at`, `last_used_at`, `remember`), one row per user and client written on every Allow. `last_used_at` records the last token issued (code issue or refresh issue/rotate), not the last API call. A remembered grant skips the consent page on later authorizations; an unchecked Remember writes `remember=0` and keeps the row so it still appears in Connected apps. Deleting an account or an admin-deleted user removes their grants too.

---

## Deployment

Deployed via the infra repo's `deploy.sh`. `DATA_DIR` must be a persistent Docker volume — the RSA keypair and SQLite database live there. If the volume is wiped, all OAuth tokens become invalid and all registered passkeys break.

See [homelab-infra/README.md](../homelab-infra/README.md) for the full deployment guide.
