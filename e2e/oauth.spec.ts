import { test, expect } from "@playwright/test";
import { apiSetup, apiLogin, BASE, getGamebacklogRedirectUri } from "./helpers";
import * as crypto from "crypto";

// Compute PKCE pair.
function pkce() {
  const verifier = crypto.randomBytes(32).toString("base64url");
  const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
  return { verifier, challenge };
}

test.describe("OAuth authorization server", () => {
  // Read the registered redirect URI once — either from E2E_GAMEBACKLOG_REDIRECT_URI
  // or directly from the DB so tests stay in sync with whatever was seeded at startup.
  let redirectUri: string;

  test.beforeAll(() => {
    redirectUri = getGamebacklogRedirectUri();
  });

  test("discovery endpoint returns required fields", async ({ request }) => {
    const resp = await request.get(`${BASE}/.well-known/oauth-authorization-server`);
    expect(resp.ok()).toBe(true);
    const meta = await resp.json();
    expect(meta.issuer).toBeTruthy();
    expect(meta.authorization_endpoint).toContain("/authorize");
    expect(meta.token_endpoint).toContain("/token");
    expect(meta.jwks_uri).toContain("/jwks.json");
    expect(meta.code_challenge_methods_supported).toContain("S256");
  });

  test("JWKS endpoint returns RSA key", async ({ request }) => {
    const resp = await request.get(`${BASE}/.well-known/jwks.json`);
    expect(resp.ok()).toBe(true);
    const { keys } = await resp.json();
    expect(keys.length).toBeGreaterThanOrEqual(1);
    expect(keys[0].kty).toBe("RSA");
    expect(keys[0].alg).toBe("RS256");
    expect(keys[0].kid).toBeTruthy();
    expect(keys[0].n).toBeTruthy();
    expect(keys[0].e).toBeTruthy();
  });

  test("authorize with unknown client_id returns error", async ({ request }) => {
    const { challenge } = pkce();
    const resp = await request.get(
      `${BASE}/authorize?client_id=unknown&redirect_uri=http://x.com&response_type=code&code_challenge=${challenge}&code_challenge_method=S256`,
      { maxRedirects: 0 }
    );
    expect(resp.status()).toBeGreaterThanOrEqual(400);
  });

  test("authorize with missing PKCE returns error", async ({ request }) => {
    const resp = await request.get(
      `${BASE}/authorize?client_id=gamebacklog-web&redirect_uri=${encodeURIComponent(redirectUri)}&response_type=code`,
      { maxRedirects: 0 }
    );
    expect(resp.status()).toBeGreaterThanOrEqual(400);
  });

  test("authorize GET without session redirects to the SPA handoff", async ({ request }) => {
    const { challenge } = pkce();
    const query =
      `client_id=gamebacklog-web&redirect_uri=${encodeURIComponent(redirectUri)}` +
      `&response_type=code&code_challenge=${challenge}&code_challenge_method=S256`;
    const resp = await request.get(`${BASE}/authorize?${query}`, { maxRedirects: 0 });
    expect(resp.status()).toBe(302);
    const location = resp.headers()["location"] ?? "";
    expect(location).toContain("/accounts/?return_to=");
    const returnTo = new URL(new URL(location).searchParams.get("return_to")!);
    expect(returnTo.pathname).toBe("/authorize");
    expect(returnTo.searchParams.get("client_id")).toBe("gamebacklog-web");
    expect(returnTo.searchParams.get("code_challenge")).toBe(challenge);
    expect(new URL(location).searchParams.get("expired")).toBeNull();
  });

  test("authorize GET with a signed-in session renders the consent page", async ({ request }) => {
    const account = await apiSetup(request, BASE);
    await apiLogin(request, BASE, account.username, account.password, account.totpSecret);
    const { challenge } = pkce();
    const resp = await request.get(
      `${BASE}/authorize?client_id=gamebacklog-web` +
        `&redirect_uri=${encodeURIComponent(redirectUri)}` +
        `&response_type=code&code_challenge=${challenge}&code_challenge_method=S256`,
      { maxRedirects: 0 }
    );
    expect(resp.status()).toBe(200);
    const html = await resp.text();
    expect(html).toContain("Authorize Game Backlog");
    expect(html).toContain("Allow Game Backlog?");
    expect(html).toContain("Remember this app");
    expect(html).toContain('name="decision" value="allow"');
    expect(html).toContain('name="decision" value="deny"');
    expect(html).not.toContain('name="password"');
    expect(html).not.toContain('name="totp"');
  });

  test("authorize GET decision=deny redirects with error=access_denied", async ({ request }) => {
    const { challenge } = pkce();
    const resp = await request.get(
      `${BASE}/authorize?client_id=gamebacklog-web` +
        `&redirect_uri=${encodeURIComponent(redirectUri)}` +
        `&response_type=code&code_challenge=${challenge}&code_challenge_method=S256` +
        `&state=handoffcancel&decision=deny`,
      { maxRedirects: 0 }
    );
    expect(resp.status()).toBe(302);
    const location = resp.headers()["location"] ?? "";
    expect(location).toContain("error=access_denied");
    expect(location).toContain("state=handoffcancel");
  });

  test("authorize POST allow with a session redirects with code", async ({ request }) => {
    const account = await apiSetup(request, BASE);
    await apiLogin(request, BASE, account.username, account.password, account.totpSecret);
    const { challenge } = pkce();

    const authorizeURL =
      `${BASE}/authorize?client_id=gamebacklog-web` +
      `&redirect_uri=${encodeURIComponent(redirectUri)}` +
      `&response_type=code&code_challenge=${challenge}&code_challenge_method=S256&state=teststate`;

    const getResp = await request.get(authorizeURL, { maxRedirects: 0 });
    expect(getResp.status()).toBe(200);
    const html = await getResp.text();
    const csrfMatch = html.match(/name="_csrf"\s+value="([^"]+)"/);
    const csrfToken = csrfMatch?.[1] ?? "";

    const resp = await request.post(`${BASE}/authorize`, {
      headers: { "X-CSRF-Token": csrfToken },
      form: {
        client_id: "gamebacklog-web",
        redirect_uri: redirectUri,
        response_type: "code",
        code_challenge: challenge,
        code_challenge_method: "S256",
        state: "teststate",
        decision: "allow",
        remember: "1",
        _csrf: csrfToken,
      },
      maxRedirects: 0,
    });
    expect(resp.status()).toBe(302);
    const location = resp.headers()["location"] ?? "";
    expect(location).toContain("code=");
    expect(location).toContain("state=teststate");
  });

  test("oauth client info endpoint validates the client and redirect", async ({ request }) => {
    const ok = await request.get(
      `${BASE}/api/oauth/client?client_id=gamebacklog-web&redirect_uri=${encodeURIComponent(redirectUri)}`
    );
    expect(ok.ok()).toBe(true);
    const body = await ok.json();
    expect(body.clientId).toBe("gamebacklog-web");
    expect(body.name).toBe("Game Backlog");
    expect(body.redirectUri).toBe(redirectUri);

    const unknown = await request.get(
      `${BASE}/api/oauth/client?client_id=nope&redirect_uri=${encodeURIComponent(redirectUri)}`
    );
    expect(unknown.status()).toBe(404);
    const badRedirect = await request.get(
      `${BASE}/api/oauth/client?client_id=gamebacklog-web&redirect_uri=${encodeURIComponent("http://evil.com/cb")}`
    );
    expect(badRedirect.status()).toBe(400);
  });
});
