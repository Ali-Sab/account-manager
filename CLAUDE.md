# account-manager

Standalone auth service and account portal. Go backend (chi + modernc SQLite) + React CSR frontend (Vite). Other services are relying parties — they redirect here for login and verify the RS256 JWTs it issues.

## Repo layout

```
cmd/server/main.go        — entry point: idempotent setup, start HTTP server
cmd/server/router.go      — all routes and limiters
internal/
  config/config.go        — env vars + defaults
  db/
    db.go                 — open SQLite (modernc, no CGO), run migrations
    queries.go            — all CRUD: users, refresh tokens, passkeys, OAuth tables
  keys/keys.go            — load/generate RSA keypair; JWKS builder
  auth/
    jwt.go                — SignToken, VerifyAccess, SignMFAToken, VerifyMFAToken (RS256)
    password.go           — PBKDF2-SHA512, 310000 iters, 64-byte key, hex output
    totp.go               — GenerateSecret, VerifyTOTP (±1 period)
    recovery.go           — GenerateRecoveryCodes (8 codes, xxxx-xxxx-xx format)
  middleware/
    auth.go               — RequireAuth: Bearer JWT check, audience=account-manager
    csrf.go               — double-submit CSRF cookie
    ratelimit.go          — in-memory fixed-window rate limiter with pruning
    clientip.go           — client address for rate-limit keys (X-Real-IP from the proxy)
  handler/
    auth.go               — /api/auth/* routes
    setup.go              — /api/setup/* routes + QR code
    webauthn.go           — /api/webauthn/* routes (go-webauthn/webauthn)
    oauth.go              — /authorize, /token, /.well-known/oauth-* (PKCE)
    session.go            — GET /api/internal/session (session check for local services)
    jwks.go               — GET /.well-known/jwks.json
  setup/setup.go          — idempotent init: RSA key gen, DB migrations, OAuth client seeding
src/                      — React CSR app
  screens/
    SetupScreen.tsx         — first-run wizard
    LoginScreen.tsx         — password + TOTP login, forgot password
    AccountScreen.tsx       — passkey management, email, change password, recovery codes
    InviteScreen.tsx        — new user account creation via invite link
    ResetPasswordScreen.tsx — password reset via emailed link
  context/AuthContext.tsx — boots via POST /api/auth/refresh
e2e/                      — Playwright e2e tests
```

## Startup

```bash
# Dev: Go server + Vite in parallel
npm run dev

# Production build (React only — Go binary built separately)
npm run build
CGO_ENABLED=0 go build -o account-manager ./cmd/server
./account-manager        # runs setup + starts server
```

The binary runs setup automatically on first start: generates RSA keys, runs migrations, seeds OAuth clients. Generated client credentials are printed to stdout once, except `claude-portal`, which is seeded silently. Secrets are stored hashed; only the `claude-mcp` secret is kept in plaintext (for the MCP settings page).

## Token design

All tokens are RS256 JWTs signed with the private key in `DATA_DIR/keys/private.pem`.

| Audience | Issued to | Expiry | Used by |
|---|---|---|---|
| `account-manager` | account-manager React SPA | 1h | account-manager UI routes |
| `gamebacklog` | game backlog app (via PKCE flow) | 1h | gamebacklog API |
| `claude-portal` | claude-portal (homelab-infra, served at `/claude/`) via PKCE flow | 1h | claude-portal |
| `pi-health` | pi-health (homelab-infra, served at `/health/`) via PKCE flow | 1h | pi-health |
| `cloud-backup` | cloud-backup web + desktop (homelab-infra, served at `/backup/`) via PKCE flow | 1h | cloud-backup-server |
| `mcp` | Claude.ai (via MCP OAuth flow) | 30d | MCP server in gamebacklog |

`auth.SignToken(priv, issuer, sub, audience, duration)` signs tokens without an admin claim. `auth.SignAccessToken(priv, issuer, sub, audience, admin, duration)` is the same signer and is used by `/token`; it sets `"admin": true` when `admin` is true. Relying parties verify locally using the public key from `/.well-known/jwks.json` — no round-trip needed.

OAuth access tokens (`/token`) of the admin user (`users.is_admin = 1`) carry `"admin": true` on every audience; other users' tokens carry no `admin` claim. The flag is re-read from the DB on every token grant, including refresh, so a demoted admin stops getting the claim on the next refresh. `claude-portal` and `pi-health` admit only tokens with `admin: true`. Discovery (`/.well-known/oauth-authorization-server`) lists `admin` and `uid` in `claims_supported`. A `/token` request for a user that no longer exists gets `400 invalid_grant`; a database error gets `500 server_error`. The admin flag is read only at grant and refresh time, so a demoted admin's existing access token keeps the `admin` claim until it expires (up to 30 days for the `mcp` audience).

OAuth access tokens also carry `uid` (`users.id`, never reused; `users.id` is AUTOINCREMENT). Password change, password reset and account deletion revoke the auth codes and refresh tokens of both `cloud-backup` clients before the change and again after it, and send their back-channel logout with reason `password_changed`, `password_reset` or `account_deleted`. The change fails (HTTP 500) if the first revoke fails. A plain sign-out (`logoutUser`) deletes every client's OAuth refresh tokens except `cloud-backup-device` and sends reason `logout`. Any future "log out everywhere" or admin forced-logout feature must revoke both cloud-backup clients and send a reason other than `logout`.

## OAuth clients

Eight well-known clients are seeded at first startup via `internal/setup/setup.go`:

- `claude-mcp` — Claude.ai's MCP connector. Audience `mcp`.
- `gamebacklog-web` — game backlog PKCE login flow. Audience `gamebacklog`. Redirect from `GAMEBACKLOG_REDIRECT_URI`, re-synced at start.
- `service-manager` — service-manager PKCE login flow. Audience `service-manager`. Redirect from `SERVICE_MANAGER_REDIRECT_URI`, re-synced at start.
- `chore-chart` — chore-chart PKCE login flow. Audience `chore-chart`. Redirect from `CHORE_CHART_REDIRECT_URI`, re-synced at start.
- `claude-portal` — claude-portal account login. Audience `claude-portal`. Redirect from `CLAUDE_PORTAL_REDIRECT_URI`, re-synced at start. Seeded silently; its secret is set by homelab-infra's `make setup-portal-sso`.
- `pi-health` — pi-health device health page, PKCE login flow. Audience `pi-health`. Redirect from `PI_HEALTH_REDIRECT_URI` and back-channel URI from `PI_HEALTH_BACKCHANNEL_URI`, re-synced at start. pi-health admits only tokens with `admin: true`.
- `cloud-backup` — cloud-backup web login. Audience `cloud-backup`. Redirect from `CLOUD_BACKUP_REDIRECT_URI` and back-channel URI from `CLOUD_BACKUP_BACKCHANNEL_URI`, re-synced at start.
- `cloud-backup-device` — cloud-backup desktop login. Audience `cloud-backup`. Same redirect and back-channel URIs as the web client.

`POST /api/mcp-client` returns the `claude-mcp` credentials only to the `gamebacklog-web` client (HTTP Basic auth); other clients get 403. It ignores the request body.

Client credentials are auto-generated and stored hashed in SQLite. The plaintext secret is printed once at first startup, except `claude-portal` (seeded silently); only `claude-mcp` keeps its plaintext stored, for `/api/mcp-client`. To rotate: delete the row from `oauth_clients` and restart.

The `/authorize` endpoint skips the consent page for already-authenticated users (valid `refreshToken` cookie).

## Login flow (account-manager UI)

1. `POST /api/auth/login` — PBKDF2 password check → returns short-lived `mfaToken` (RS256, 5m, `mfaPending: true`)
2. `POST /api/auth/mfa` — TOTP check → sets `refreshToken` httpOnly cookie (30d), returns `accessToken` (1h)
3. On subsequent loads: `POST /api/auth/refresh` (CSRF-protected) → returns fresh `accessToken`
4. An account with no TOTP secret cannot pass a TOTP check. It signs in with a passkey, or with password plus a recovery code. Password reset by email needs a TOTP code.
5. `/accounts/?return_to=<https address on this host, port 8444>` returns to that address after sign-in.

## Session check

`GET /api/internal/session` is for services on the same host that need to know who a browser is. It reads the `refreshToken` cookie and answers:

- `200 {"admin":true}` — live session of the admin
- `403` — signed in, not the admin
- `401` — no valid session
- `500` — the check could not be made

The reverse proxy must not publish it.

## Rate limits

Each bucket counts per client address, except the per-account bucket. nginx sets `X-Real-IP`, and account-manager reads it only when the direct peer is a loopback or private address. IPv6 addresses count per /64, except Tailscale addresses (`fd7a:115c:a1e0::/48`), which count per address.

- Sign-in routes (`/authorize` POST, `/api/auth/login`, `/mfa`, `/recovery`, passkey routes, email verify, forgot and reset password): every request counts.
- `/api/auth/refresh`: every request counts, in its own bucket.
- Setup and invite routes: every request counts, in their own bucket.
- Failed client authentications on `/token` and `/api/mcp-client`.
- Wrong TOTP, recovery or reset codes, per account, at half of `RATE_LIMIT_MAX` (at least 1). A wrong password does not count here.
- Failed password logins on `POST /api/auth/login`: locked per account (any trimmed username, including unknown names and names outside the username format; names over 128 bytes are tracked under a sha256 digest key) after 5 failures for 24 hours — `429` with `Retry-After`. Passkey sign-in is not blocked; successful password login, password reset and change-password clear it.

A slot is taken before each code or client-secret check and given back when the check passes, so only failed attempts count.

Expired entries are pruned. At 10000 keys per limiter, new public addresses share one bucket. Loopback, private and Tailscale (`100.64.0.0/10`) addresses, and account keys, always get their own entry.

## Validation rules

- **Usernames**: `[a-zA-Z0-9_-]`, 1–32 characters. Enforced at setup, invite accept, and (via WebAuthn) passkey registration.
- **Passwords**: minimum 12 characters. Enforced at setup, invite accept, change-password, reset-password, and WebAuthn passkey setup.
- **Email**: optional everywhere. When provided, must match `user@domain.tld` format.

## Database (SQLite)

Auth tables only — no game data. Tables: `users`, `refresh_tokens`, `passkey_credentials`, `webauthn_challenges`, `setup_state`, `pending_setup`, `oauth_clients`, `oauth_auth_codes`, `oauth_refresh_tokens`, `pending_invites`, `password_reset_tokens`, `login_lockouts`.

DB file: `DATA_DIR/account-manager.db` (default: `./data/account-manager.db`).

Uses `modernc.org/sqlite` (pure Go, no CGO) — no C toolchain needed.

## SMTP / email

Password reset emails require SMTP. Three TLS modes via `SMTP_TLS`:

| Mode | Port | Use |
|------|------|-----|
| `starttls` (default) | 587 | Standard submission, upgrades to TLS |
| `tls` | 465 | Implicit TLS (SMTPS) |
| `none` | any | Dev only — no encryption |

## Environment variables

See `.env.example`. Key vars:

```
PORT=3001
DATA_DIR=./data
CSRF_SECRET=
JWT_ISSUER=http://localhost:3001       # token issuer; emailed and invite links use its scheme and host
WEBAUTHN_RP_ID=localhost
GAMEBACKLOG_REDIRECT_URI=http://localhost:3000/auth/callback
CLAUDE_PORTAL_REDIRECT_URI=http://localhost:7681/oauth/callback
PI_HEALTH_REDIRECT_URI=http://localhost:8084/health/oauth/callback
```

## Testing

```bash
go test ./...            # unit + integration tests
npm run test:e2e         # Playwright e2e (requires Go binary + npm run build)
```

## Deployment

Runs behind Nginx + Tailscale Funnel on a Raspberry Pi. OAuth and JWKS endpoints are at root paths (`/authorize`, `/token`, `/.well-known/`) because Claude.ai and OAuth specs require them unprefixed. The account-manager UI is at `/account-manager/`. Nginx config and systemd unit are written by `setup-pi.sh` in the gamebacklog repo.

## Relation to gamebacklog

- gamebacklog redirects to `/authorize` here for login (PKCE flow)
- gamebacklog verifies RS256 `gamebacklog`-audience tokens using the public key from `/.well-known/jwks.json`
- gamebacklog's MCP server verifies `mcp`-audience tokens the same way
- No shared database — account-manager owns all auth state
