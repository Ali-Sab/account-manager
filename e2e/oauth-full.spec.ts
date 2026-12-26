// Full OAuth PKCE flow: authorize → code → token exchange → refresh rotation.
// Also covers: SSO skip (authed cookie), denial, logout, discovery endpoints.
import { test, expect } from "@playwright/test";
import * as crypto from "crypto";
import { apiSetup, apiLogin, getOAuthClientSecret, queryDB, BASE, getGamebacklogRedirectUri } from "./helpers";

function pkce() {
  const verifier = crypto.randomBytes(32).toString("base64url");
  const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
  return { verifier, challenge };
}

// Obtain an auth code through the signed-in consent POST (or a remembered grant's 302).
async function getAuthCode(
  request: any,
  username: string,
  password: string,
  totpSecret: string,
  redirectUri: string,
  challenge: string,
  state = "teststate",
  remember = "0"
): Promise<string> {
  await apiLogin(request, BASE, username, password, totpSecret);
  const authorizeURL =
    `${BASE}/authorize?client_id=gamebacklog-web` +
    `&redirect_uri=${encodeURIComponent(redirectUri)}` +
    `&response_type=code&code_challenge=${challenge}&code_challenge_method=S256&state=${state}`;

  const getResp = await request.get(authorizeURL, { maxRedirects: 0 });
  let location = getResp.headers()["location"] ?? "";
  if (getResp.status() !== 302) {
    const html = await getResp.text();
    const csrfToken = html.match(/name="_csrf"\s+value="([^"]+)"/)?.[1] ?? "";
    const postResp = await request.post(`${BASE}/authorize`, {
      headers: { "X-CSRF-Token": csrfToken },
      form: {
        client_id: "gamebacklog-web",
        redirect_uri: redirectUri,
        response_type: "code",
        code_challenge: challenge,
        code_challenge_method: "S256",
        state,
        decision: "allow",
        remember,
        _csrf: csrfToken,
      },
      maxRedirects: 0,
    });
    location = postResp.headers()["location"] ?? "";
  }
  const match = location.match(/[?&]code=([^&]+)/);
  if (!match) throw new Error(`No code in redirect: ${location}`);
  return match[1];
}

test.describe("OAuth full flow", () => {
  let totpSecret: string;
  let redirectUri: string;
  let clientSecret: string;

  test.beforeAll(async ({ request }) => {
    const account = await apiSetup(request, BASE);
    totpSecret = account.totpSecret;
    redirectUri = getGamebacklogRedirectUri();
    clientSecret = getOAuthClientSecret("gamebacklog-web");
  });

  // ── Discovery ─────────────────────────────────────────────────────────────────

  test("/.well-known/oauth-protected-resource returns required fields", async ({ request }) => {
    const resp = await request.get(`${BASE}/.well-known/oauth-protected-resource`);
    expect(resp.ok()).toBe(true);
    const body = await resp.json();
    expect(body.resource).toBeTruthy();
    expect(Array.isArray(body.authorization_servers)).toBe(true);
    expect(body.authorization_servers[0]).toContain("localhost");
  });

  test("/.well-known/oauth-protected-resource supports path suffix", async ({ request }) => {
    const resp = await request.get(`${BASE}/.well-known/oauth-protected-resource/mcp`);
    expect(resp.ok()).toBe(true);
    const body = await resp.json();
    expect(body.resource).toContain("/mcp");
  });

  test("discovery endpoint includes end_session_endpoint", async ({ request }) => {
    const resp = await request.get(`${BASE}/.well-known/oauth-authorization-server`);
    const meta = await resp.json();
    expect(meta.end_session_endpoint).toContain("/logout");
  });

  // ── Authorization code flow ───────────────────────────────────────────────────

  test("full PKCE flow: auth code → POST /token → access_token + refresh_token", async ({
    request,
  }) => {
    const { verifier, challenge } = pkce();
    const code = await getAuthCode(request, "alice", "password1234", totpSecret, redirectUri, challenge);

    const tokenResp = await request.post(`${BASE}/token`, {
      form: {
        grant_type: "authorization_code",
        client_id: "gamebacklog-web",
        client_secret: clientSecret,
        code,
        redirect_uri: redirectUri,
        code_verifier: verifier,
      },
    });
    expect(tokenResp.ok()).toBe(true);
    const body = await tokenResp.json();
    expect(body.access_token).toBeTruthy();
    expect(body.refresh_token).toBeTruthy();
    expect(body.token_type).toBe("bearer");
    expect(typeof body.expires_in).toBe("number");
  });

  test("issued JWT has correct audience (gamebacklog)", async ({ request }) => {
    const { verifier, challenge } = pkce();
    const code = await getAuthCode(request, "alice", "password1234", totpSecret, redirectUri, challenge);

    const tokenResp = await request.post(`${BASE}/token`, {
      form: {
        grant_type: "authorization_code",
        client_id: "gamebacklog-web",
        client_secret: clientSecret,
        code,
        redirect_uri: redirectUri,
        code_verifier: verifier,
      },
    });
    const { access_token } = await tokenResp.json();

    // Decode the JWT payload (no signature check — we just want the claims).
    const [, payloadB64] = access_token.split(".");
    const payload = JSON.parse(Buffer.from(payloadB64, "base64url").toString());
    // aud may be a string or a single-element array depending on the JWT library.
    const aud = Array.isArray(payload.aud) ? payload.aud[0] : payload.aud;
    expect(aud).toBe("gamebacklog");
    expect(payload.sub).toBe("alice");
  });

  test("POST /token with wrong code_verifier returns invalid_grant", async ({ request }) => {
    const { challenge } = pkce();
    const code = await getAuthCode(request, "alice", "password1234", totpSecret, redirectUri, challenge);

    const tokenResp = await request.post(`${BASE}/token`, {
      form: {
        grant_type: "authorization_code",
        client_id: "gamebacklog-web",
        client_secret: clientSecret,
        code,
        redirect_uri: redirectUri,
        code_verifier: crypto.randomBytes(32).toString("base64url"), // wrong verifier
      },
    });
    expect(tokenResp.status()).toBe(400);
    expect((await tokenResp.json()).error).toContain("invalid_grant");
  });

  test("POST /token with wrong client_secret returns invalid_client", async ({ request }) => {
    const { verifier, challenge } = pkce();
    const code = await getAuthCode(request, "alice", "password1234", totpSecret, redirectUri, challenge);

    const tokenResp = await request.post(`${BASE}/token`, {
      form: {
        grant_type: "authorization_code",
        client_id: "gamebacklog-web",
        client_secret: "totallywrongsecret",
        code,
        redirect_uri: redirectUri,
        code_verifier: verifier,
      },
    });
    expect(tokenResp.status()).toBe(401);
  });

  test("POST /token with replayed auth code returns invalid_grant", async ({ request }) => {
    const { verifier, challenge } = pkce();
    const code = await getAuthCode(request, "alice", "password1234", totpSecret, redirectUri, challenge);

    const params = {
      form: {
        grant_type: "authorization_code",
        client_id: "gamebacklog-web",
        client_secret: clientSecret,
        code,
        redirect_uri: redirectUri,
        code_verifier: verifier,
      },
    };

    const first = await request.post(`${BASE}/token`, params);
    expect(first.ok()).toBe(true);

    const second = await request.post(`${BASE}/token`, params);
    expect(second.status()).toBe(400); // code already consumed
  });

  test("POST /token with unsupported grant_type returns error", async ({ request }) => {
    const tokenResp = await request.post(`${BASE}/token`, {
      form: {
        grant_type: "client_credentials",
        client_id: "gamebacklog-web",
        client_secret: clientSecret,
      },
    });
    expect(tokenResp.status()).toBe(400);
  });

  test("POST /token with unknown client_id returns invalid_client", async ({ request }) => {
    const tokenResp = await request.post(`${BASE}/token`, {
      form: {
        grant_type: "authorization_code",
        client_id: "nonexistent-client",
        client_secret: "secret",
        code: "fakecode",
        redirect_uri: redirectUri,
        code_verifier: crypto.randomBytes(32).toString("base64url"),
      },
    });
    expect(tokenResp.status()).toBe(401);
  });

  // ── Token refresh + rotation ──────────────────────────────────────────────────

  test("refresh_token grant returns new access_token and rotates refresh_token", async ({
    request,
  }) => {
    const { verifier, challenge } = pkce();
    const code = await getAuthCode(request, "alice", "password1234", totpSecret, redirectUri, challenge);

    const tokenResp = await request.post(`${BASE}/token`, {
      form: {
        grant_type: "authorization_code",
        client_id: "gamebacklog-web",
        client_secret: clientSecret,
        code,
        redirect_uri: redirectUri,
        code_verifier: verifier,
      },
    });
    const { refresh_token: originalRT } = await tokenResp.json();

    // Use the refresh token to get new tokens.
    const refreshResp = await request.post(`${BASE}/token`, {
      form: {
        grant_type: "refresh_token",
        client_id: "gamebacklog-web",
        client_secret: clientSecret,
        refresh_token: originalRT,
      },
    });
    expect(refreshResp.ok()).toBe(true);
    const refreshBody = await refreshResp.json();
    expect(refreshBody.access_token).toBeTruthy();
    expect(refreshBody.refresh_token).toBeTruthy();
    expect(refreshBody.refresh_token).not.toBe(originalRT);
  });

  test("replayed refresh_token returns invalid_grant (rotation invalidates old token)", async ({
    request,
  }) => {
    const { verifier, challenge } = pkce();
    const code = await getAuthCode(request, "alice", "password1234", totpSecret, redirectUri, challenge);

    const tokenResp = await request.post(`${BASE}/token`, {
      form: {
        grant_type: "authorization_code",
        client_id: "gamebacklog-web",
        client_secret: clientSecret,
        code,
        redirect_uri: redirectUri,
        code_verifier: verifier,
      },
    });
    const { refresh_token } = await tokenResp.json();

    // Use once — rotates.
    await request.post(`${BASE}/token`, {
      form: {
        grant_type: "refresh_token",
        client_id: "gamebacklog-web",
        client_secret: clientSecret,
        refresh_token,
      },
    });

    // Replay the original token — should fail.
    const replayResp = await request.post(`${BASE}/token`, {
      form: {
        grant_type: "refresh_token",
        client_id: "gamebacklog-web",
        client_secret: clientSecret,
        refresh_token,
      },
    });
    expect(replayResp.status()).toBe(400);
  });

  // ── SSO skip (remembered grant) ────────────────────────────────────────────────

  test("GET /authorize with a remembered grant skips consent and redirects with code", async ({
    request,
  }) => {
    await apiLogin(request, BASE, "alice", "password1234", totpSecret);
    const choreRedirect = queryDB(
      "SELECT json_extract(redirect_uris, '$[0]') FROM oauth_clients WHERE client_id = 'chore-chart'"
    );
    const { challenge } = pkce();
    const baseURL =
      `${BASE}/authorize?client_id=chore-chart` +
      `&redirect_uri=${encodeURIComponent(choreRedirect)}` +
      `&response_type=code&code_challenge=${challenge}&code_challenge_method=S256`;

    // First visit: consent page, allow with Remember checked.
    const getResp = await request.get(baseURL, { maxRedirects: 0 });
    expect(getResp.status()).toBe(200);
    const html = await getResp.text();
    expect(html).toContain("Allow Chore Chart?");
    const csrfToken = html.match(/name="_csrf"\s+value="([^"]+)"/)?.[1] ?? "";
    const allowResp = await request.post(`${BASE}/authorize`, {
      headers: { "X-CSRF-Token": csrfToken },
      form: {
        client_id: "chore-chart",
        redirect_uri: choreRedirect,
        response_type: "code",
        code_challenge: challenge,
        code_challenge_method: "S256",
        state: "sso",
        decision: "allow",
        remember: "1",
        _csrf: csrfToken,
      },
      maxRedirects: 0,
    });
    expect(allowResp.status()).toBe(302);
    expect(allowResp.headers()["location"]).toContain("code=");

    // Second visit: remembered grant auto-issues the code.
    const ssoResp = await request.get(`${baseURL}&state=sso`, { maxRedirects: 0 });
    expect(ssoResp.status()).toBe(302);
    const location = ssoResp.headers()["location"] ?? "";
    expect(location).toContain("code=");
    expect(location).toContain("state=sso");
  });

  // ── Denial and handoff ────────────────────────────────────────────────────────

  test("POST /authorize with decision=deny redirects with error=access_denied", async ({
    request,
  }) => {
    const { challenge } = pkce();
    const csrfResp = await request.get(`${BASE}/api/auth/csrf`);
    const { csrfToken } = await csrfResp.json();

    const postResp = await request.post(`${BASE}/authorize`, {
      headers: { "X-CSRF-Token": csrfToken },
      form: {
        client_id: "gamebacklog-web",
        redirect_uri: redirectUri,
        response_type: "code",
        code_challenge: challenge,
        code_challenge_method: "S256",
        state: "denied",
        decision: "deny",
        _csrf: csrfToken,
      },
      maxRedirects: 0,
    });
    const location = postResp.headers()["location"] ?? "";
    expect(location).toContain("error=access_denied");
    expect(location).toContain("state=denied");
  });

  test("GET /authorize with decision=deny redirects with error=access_denied (handoff Cancel)", async ({
    request,
  }) => {
    const { challenge } = pkce();
    const resp = await request.get(
      `${BASE}/authorize?client_id=gamebacklog-web` +
        `&redirect_uri=${encodeURIComponent(redirectUri)}` +
        `&response_type=code&code_challenge=${challenge}&code_challenge_method=S256&state=cancel` +
        `&decision=deny`,
      { maxRedirects: 0 }
    );
    expect(resp.status()).toBe(302);
    const location = resp.headers()["location"] ?? "";
    expect(location).toContain("error=access_denied");
    expect(location).toContain("state=cancel");
  });

  test("POST /authorize allow without session redirects to the SPA handoff with expired=1", async ({
    request,
  }) => {
    const { challenge } = pkce();
    const csrfResp = await request.get(`${BASE}/api/auth/csrf`);
    const { csrfToken } = await csrfResp.json();

    const postResp = await request.post(`${BASE}/authorize`, {
      headers: { "X-CSRF-Token": csrfToken },
      form: {
        client_id: "gamebacklog-web",
        redirect_uri: redirectUri,
        response_type: "code",
        code_challenge: challenge,
        code_challenge_method: "S256",
        state: "expired",
        decision: "allow",
        _csrf: csrfToken,
      },
      maxRedirects: 0,
    });
    expect(postResp.status()).toBe(302);
    const location = postResp.headers()["location"] ?? "";
    expect(location).toContain("/accounts/?return_to=");
    expect(location).toContain("expired=1");
  });

  test("POST /authorize allow with an unchecked Remember stores remember=0 and keeps asking", async ({
    request,
  }) => {
    await apiLogin(request, BASE, "alice", "password1234", totpSecret);
    const { challenge } = pkce();
    const authorizeURL =
      `${BASE}/authorize?client_id=gamebacklog-web` +
      `&redirect_uri=${encodeURIComponent(redirectUri)}` +
      `&response_type=code&code_challenge=${challenge}&code_challenge_method=S256`;
    const getResp = await request.get(authorizeURL, { maxRedirects: 0 });
    expect(getResp.status()).toBe(200);
    const html = await getResp.text();
    const csrfToken = html.match(/name="_csrf"\s+value="([^"]+)"/)?.[1] ?? "";
    const allowResp = await request.post(`${BASE}/authorize`, {
      headers: { "X-CSRF-Token": csrfToken },
      form: {
        client_id: "gamebacklog-web",
        redirect_uri: redirectUri,
        response_type: "code",
        code_challenge: challenge,
        code_challenge_method: "S256",
        decision: "allow",
        _csrf: csrfToken,
      },
      maxRedirects: 0,
    });
    expect(allowResp.status()).toBe(302);
    expect(allowResp.headers()["location"]).toContain("code=");

    const again = await request.get(authorizeURL, { maxRedirects: 0 });
    expect(again.status()).toBe(200);
    const againHtml = await again.text();
    expect(againHtml).toContain("You’ll be asked again next time Game Backlog asks for your account.");
  });

  // ── Logout ────────────────────────────────────────────────────────────────────

  test("GET /logout clears session cookie and returns HTML page", async ({ request }) => {
    await apiLogin(request, BASE, "alice", "password1234", totpSecret);

    const resp = await request.get(`${BASE}/logout`);
    expect(resp.ok()).toBe(true);
    const html = await resp.text();
    expect(html).toContain("signed out");

    // Cookie should be cleared — refresh must now fail.
    const csrfResp = await request.get(`${BASE}/api/auth/csrf`);
    const { csrfToken } = await csrfResp.json();
    const refreshResp = await request.post(`${BASE}/api/auth/refresh`, {
      headers: { "X-CSRF-Token": csrfToken },
    });
    expect(refreshResp.status()).toBe(401);
  });

  test("GET /logout with valid post_logout_redirect_uri shows continue link", async ({
    request,
  }) => {
    // The redirect URI is localhost:3000 (same origin as gamebacklog-web's registered URI).
    const postLogoutURI = "http://localhost:3000/after-logout";
    const resp = await request.get(
      `${BASE}/logout?post_logout_redirect_uri=${encodeURIComponent(postLogoutURI)}`
    );
    expect(resp.ok()).toBe(true);
    const html = await resp.text();
    expect(html).toContain(postLogoutURI);
  });

  test("GET /logout with unregistered redirect URI origin returns 400", async ({ request }) => {
    const resp = await request.get(
      `${BASE}/logout?post_logout_redirect_uri=${encodeURIComponent("http://evil.com/steal")}`
    );
    expect(resp.status()).toBe(400);
  });

  test("GET /logout with malformed redirect URI returns 400", async ({ request }) => {
    const resp = await request.get(
      `${BASE}/logout?post_logout_redirect_uri=not-a-uri`
    );
    expect(resp.status()).toBe(400);
  });

  // ── /oauth/* alias routes ─────────────────────────────────────────────────────

  // ── redirect_uri validation ───────────────────────────────────────────────────

  test("GET /authorize with unregistered redirect_uri returns 400", async ({ request }) => {
    const { challenge } = pkce();
    const resp = await request.get(
      `${BASE}/authorize?client_id=gamebacklog-web` +
        `&redirect_uri=${encodeURIComponent("http://evil.com/steal")}` +
        `&response_type=code&code_challenge=${challenge}&code_challenge_method=S256`,
      { maxRedirects: 0 }
    );
    expect(resp.status()).toBe(400);
  });

  test("POST /authorize with unregistered redirect_uri returns 400", async ({ request }) => {
    const { challenge } = pkce();
    const csrfResp = await request.get(`${BASE}/api/auth/csrf`);
    const { csrfToken } = await csrfResp.json();

    const resp = await request.post(`${BASE}/authorize`, {
      headers: { "X-CSRF-Token": csrfToken },
      form: {
        client_id: "gamebacklog-web",
        redirect_uri: "http://evil.com/steal",
        code_challenge: challenge,
        code_challenge_method: "S256",
        decision: "allow",
        _csrf: csrfToken,
      },
      maxRedirects: 0,
    });
    expect(resp.status()).toBe(400);
  });

  // ── refresh_token grant edge cases ────────────────────────────────────────────

  test("refresh_token grant with wrong client_secret returns 401", async ({ request }) => {
    const { verifier, challenge } = pkce();
    const code = await getAuthCode(request, "alice", "password1234", totpSecret, redirectUri, challenge);

    const tokenResp = await request.post(`${BASE}/token`, {
      form: {
        grant_type: "authorization_code",
        client_id: "gamebacklog-web",
        client_secret: clientSecret,
        code,
        redirect_uri: redirectUri,
        code_verifier: verifier,
      },
    });
    const { refresh_token } = await tokenResp.json();

    const refreshResp = await request.post(`${BASE}/token`, {
      form: {
        grant_type: "refresh_token",
        client_id: "gamebacklog-web",
        client_secret: "totallywrongsecret",
        refresh_token,
      },
    });
    expect(refreshResp.status()).toBe(401);
  });

  test("refresh_token grant with unknown client_id returns 401", async ({ request }) => {
    const { verifier, challenge } = pkce();
    const code = await getAuthCode(request, "alice", "password1234", totpSecret, redirectUri, challenge);

    const tokenResp = await request.post(`${BASE}/token`, {
      form: {
        grant_type: "authorization_code",
        client_id: "gamebacklog-web",
        client_secret: clientSecret,
        code,
        redirect_uri: redirectUri,
        code_verifier: verifier,
      },
    });
    const { refresh_token } = await tokenResp.json();

    const refreshResp = await request.post(`${BASE}/token`, {
      form: {
        grant_type: "refresh_token",
        client_id: "nonexistent-client",
        client_secret: "anysecret",
        refresh_token,
      },
    });
    expect(refreshResp.status()).toBe(401);
  });

  // ── /oauth/* alias routes ─────────────────────────────────────────────────────

  test("/oauth/authorize aliases /authorize (anonymous GET redirects to handoff)", async ({ request }) => {
    const { challenge } = pkce();
    const resp = await request.get(
      `${BASE}/oauth/authorize?client_id=gamebacklog-web` +
        `&redirect_uri=${encodeURIComponent(redirectUri)}` +
        `&response_type=code&code_challenge=${challenge}&code_challenge_method=S256`,
      { maxRedirects: 0 }
    );
    expect(resp.status()).toBe(302);
    expect(resp.headers()["location"] ?? "").toContain("/accounts/?return_to=");
  });

  test("GET /token returns probe response", async ({ request }) => {
    const resp = await request.get(`${BASE}/token`);
    expect(resp.ok()).toBe(true);
    expect((await resp.json()).token_endpoint).toBe(true);
  });
});
