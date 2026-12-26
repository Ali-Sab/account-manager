# Needs backend — "The Front Door" Part B

**Status: implemented in main `6a43df3` (25 Dec 2026).** Kept as the record of what Part B added.

1. **Passkey, recovery code and forgot-password on the Authorize page** — done (B.1a): `AuthorizeGET` with no valid refresh cookie redirects to `/accounts/?return_to=<authorize URL>`; the SPA owns sign-in and returns to `/accounts/authorize`; `returnTo.ts` accepts same-host `/accounts/authorize`; `GET /api/oauth/client` validates `client_id` + `redirect_uri` and returns the registered name/redirect.
2. **True consent for signed-in users** — done (B.2): `oauth_grants` table (per user × per client, `remember` flag), consent screen `Allow <Client>?` with `Remember this app` (default on) / `Allow` / `Deny`, `GET/DELETE /api/account/apps`, Connected apps section, logout switch via `post_logout_redirect_uri` allowlist.
3. **Passkey names** — done (B.3): optional `name` on `POST /api/webauthn/add-device/finish` (default `Device <n>`), `PATCH /api/webauthn/credentials/{id}`, inline Rename in Account Settings.
4. **Resend verification email** — done (B.4): `Resend link` uses existing `PUT /api/auth/email`; server limiter 3 sends / 15 min per user.
5. **Connected apps / revoke access** — done (B.2): revoke deletes the grant, the user's refresh tokens for that client and unconsumed auth codes.
6. **Access token lifetime + kill switch** — done: all OAuth access tokens (including MCP) and Account Manager browser access tokens last 15 minutes; server signing-key rotation with `kid` + retired public keys in JWKS (`rotate-keys` command; live reload; clears refresh tokens/codes).
7. **Token scope copy** — confirmed: `SignOAuthAccessToken` claims carry `sub`, `admin`, `uid`, `aud`; no password, email or passkey data is shared with OAuth clients.
