# Needs backend — "The Front Door" Part B

Part A ships the full family shell, Doorplate, Request plate and theme picker on
both the SPA and the Go-rendered Authorize page. These items from the approved
design need a backend or product change and are not implemented:

1. **Passkey, recovery code and forgot-password on the Authorize page.**
   Today `/authorize` is Go-rendered and accepts username/password/TOTP only.
   Recommended path (spec B.1a): `AuthorizeGET` with no valid refresh cookie
   redirects to `/accounts/?return_to=<authorize URL>`, the SPA owns the sign-in
   (passkey, password+TOTP, recovery, forgot), then returns to `/authorize` where
   the existing signed-in SSO branch issues the code. Needs:
   - `src/returnTo.ts` to accept same-host `/accounts/authorize` URLs (today
     only port 8444 is allowed).
   - Client name and redirect URI for the Request plate (query params escaped as
     display text, or a public `GET /api/oauth/client?client_id=...` that
     validates `client_id` + `redirect_uri`).
2. **True consent for already-signed-in users.** A valid refresh cookie makes
   `AuthorizeGET` issue a code immediately. An Allow/Deny screen for signed-in
   users needs a per-user/per-client grant table and a consent render path.
   Until then the page copy is `Sign in & allow` / `Cancel` (deny sends
   `error=access_denied`), which is truthful.
3. **Passkey names.** The backend names new credentials `Device 1`, `Device 2`.
   Optional product gap: accept a name when adding or add a rename endpoint.
   Account Settings shows the backend names as-is.
4. **Resend verification email.** Account Settings shows the pending email and
   lets the user cancel it; sending a new link needs an endpoint (today only
   `PUT /api/auth/email` re-sends).
5. **Connected apps / revoke access** list on the Account page needs an
   endpoint; not in the approved Part A scope.

Confirmed true for Part A consent copy: `SignOAuthAccessToken` claims carry
`sub` (username), `admin`, `uid`, `aud`. No password, email or passkey data is
shared with OAuth clients.
