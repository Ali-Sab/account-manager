import { test, expect } from "@playwright/test";
import * as crypto from "crypto";
import fs from "fs";
import path from "path";
import { apiSetup, apiLogin, queryDB, BASE } from "./helpers";

function pkce() {
  const verifier = crypto.randomBytes(32).toString("base64url");
  const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
  return { verifier, challenge };
}

test.describe("Part B — consent, connected apps, passkey names", () => {
  let totpSecret: string;

  test.beforeAll(async ({ request }) => {
    const account = await apiSetup(request, BASE);
    totpSecret = account.totpSecret;
  });

  test("consent Allow creates a grant listed in Connected apps, Revoke removes it", async ({
    request,
  }) => {
    const redirectUri = queryDB(
      "SELECT json_extract(redirect_uris, '$[0]') FROM oauth_clients WHERE client_id = 'pi-health'"
    );
    const login = await apiLogin(request, BASE, "alice", "password1234", totpSecret);
    const { challenge } = pkce();
    const authorizeURL =
      `${BASE}/authorize?client_id=pi-health` +
      `&redirect_uri=${encodeURIComponent(redirectUri)}` +
      `&response_type=code&code_challenge=${challenge}&code_challenge_method=S256`;
    const getResp = await request.get(authorizeURL, { maxRedirects: 0 });
    expect(getResp.status()).toBe(200);
    const html = await getResp.text();
    expect(html).toContain("Allow Pi Health?");
    expect(html).toContain("Signed in as <strong>alice</strong>");
    const csrfToken = html.match(/name="_csrf"\s+value="([^"]+)"/)?.[1] ?? "";
    const allow = await request.post(`${BASE}/authorize`, {
      headers: { "X-CSRF-Token": csrfToken },
      form: {
        client_id: "pi-health",
        redirect_uri: redirectUri,
        response_type: "code",
        code_challenge: challenge,
        code_challenge_method: "S256",
        decision: "allow",
        remember: "1",
        _csrf: csrfToken,
      },
      maxRedirects: 0,
    });
    expect(allow.status()).toBe(302);
    expect(allow.headers()["location"]).toContain("code=");

    const headers = {
      Authorization: `Bearer ${login.accessToken}`,
      "X-CSRF-Token": login.csrfToken,
    };
    const listResp = await request.get(`${BASE}/api/account/apps`, { headers });
    expect(listResp.ok()).toBe(true);
    const { apps } = await listResp.json();
    const pi = apps.find((a: any) => a.clientId === "pi-health");
    expect(pi).toBeTruthy();
    expect(pi.name).toBe("Pi Health");
    expect(pi.redirectUri).toBe(redirectUri);
    expect(pi.remember).toBe(true);
    expect(typeof pi.grantedAt).toBe("string");
    expect(typeof pi.lastUsedAt).toBe("string");

    const revoke = await request.delete(`${BASE}/api/account/apps/pi-health`, { headers });
    expect(revoke.ok()).toBe(true);
    const after = await request.get(`${BASE}/api/account/apps`, { headers });
    const afterApps = (await after.json()).apps;
    expect(afterApps.find((a: any) => a.clientId === "pi-health")).toBeFalsy();

    // Idempotent.
    const again = await request.delete(`${BASE}/api/account/apps/pi-health`, { headers });
    expect(again.ok()).toBe(true);
  });

  test("passkey rename updates the caller's row and rejects missing rows", async ({ request }) => {
    const login = await apiLogin(request, BASE, "alice", "password1234", totpSecret);
    const headers = {
      Authorization: `Bearer ${login.accessToken}`,
      "X-CSRF-Token": login.csrfToken,
    };
    queryDB(
      "DELETE FROM passkey_credentials WHERE credential_id = 'e2e-cred'"
    );
    queryDB(
      `INSERT INTO passkey_credentials (credential_id, username, public_key, counter, device_name, created_at, backup_eligible, backup_state)
       VALUES ('e2e-cred', 'alice', 'pk', 0, 'Device 1', '2026-01-01T00:00:00Z', 1, 0)`
    );
    try {
      const rename = await request.patch(`${BASE}/api/webauthn/credentials/e2e-cred`, {
        headers,
        data: { name: "Alison’s iPad" },
      });
      expect(rename.ok()).toBe(true);
      const list = await request.get(`${BASE}/api/webauthn/credentials`, { headers: { Authorization: headers.Authorization } });
      const creds = await list.json();
      expect(creds.find((c: any) => c.credentialId === "e2e-cred").deviceName).toBe("Alison’s iPad");

      const empty = await request.patch(`${BASE}/api/webauthn/credentials/e2e-cred`, {
        headers,
        data: { name: "   " },
      });
      expect(empty.status()).toBe(400);
      expect((await empty.json()).error).toBe("Enter a name for this passkey.");

      const longName = await request.patch(`${BASE}/api/webauthn/credentials/e2e-cred`, {
        headers,
        data: { name: "a".repeat(41) },
      });
      expect(longName.status()).toBe(400);
      expect((await longName.json()).error).toBe("That name is too long. Use 40 characters or fewer.");

      const missing = await request.patch(`${BASE}/api/webauthn/credentials/nope`, {
        headers,
        data: { name: "X" },
      });
      expect(missing.status()).toBe(404);
    } finally {
      queryDB("DELETE FROM passkey_credentials WHERE credential_id = 'e2e-cred'");
    }
  });

  test("Use a different account logout redirects back to the authorize URL", async ({ request }) => {
    await apiLogin(request, BASE, "alice", "password1234", totpSecret);
    const redirectUri = queryDB(
      "SELECT json_extract(redirect_uris, '$[0]') FROM oauth_clients WHERE client_id = 'pi-health'"
    );
    const { challenge } = pkce();
    const authorizeURL =
      `${BASE}/authorize?client_id=pi-health` +
      `&redirect_uri=${encodeURIComponent(redirectUri)}` +
      `&response_type=code&code_challenge=${challenge}&code_challenge_method=S256`;
    const target = `${BASE}/accounts/authorize?` + authorizeURL.split("?")[1];
    const logout = await request.get(
      `${BASE}/logout?post_logout_redirect_uri=${encodeURIComponent(target)}`,
      { maxRedirects: 0 }
    );
    expect(logout.status()).toBe(302);
    expect(logout.headers()["location"]).toBe(target);
  });
});

test.describe("Part B — SPA states", () => {
  const authorizeURL = (base: string) => {
    const redirectUri = "https://ali.example/chores/oauth/callback";
    return `${base}/accounts/authorize?client_id=chore-chart&redirect_uri=${encodeURIComponent(redirectUri)}&response_type=code&code_challenge=abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG&code_challenge_method=S256&state=st`;
  };

  // The Go test server serves dist/ at /, while the production SPA base is /accounts/.
  async function serveSpa(page: import("@playwright/test").Page) {
    const dist = path.resolve(__dirname, "..", "dist");
    const mime: Record<string, string> = {
      ".html": "text/html", ".js": "application/javascript", ".css": "text/css",
      ".woff2": "font/woff2", ".svg": "image/svg+xml",
    };
    await page.route("**/accounts/**", async (route) => {
      const u = new URL(route.request().url());
      if (u.pathname.startsWith("/accounts/api/")) return route.fallback();
      let file: string;
      if (u.pathname === "/accounts/" || u.pathname === "/accounts/index.html") {
        file = path.join(dist, "index.html");
      } else if (u.pathname.startsWith("/accounts/assets/")) {
        file = path.join(dist, "assets", u.pathname.slice("/accounts/assets/".length));
      } else if (u.pathname.startsWith("/accounts/fonts/")) {
        file = path.join(dist, "fonts", u.pathname.slice("/accounts/fonts/".length));
      } else {
        file = path.join(dist, "index.html");
      }
      if (!fs.existsSync(file)) return route.fulfill({ status: 404, body: "not found" });
      return route.fulfill({
        status: 200,
        contentType: mime[path.extname(file)] ?? "application/octet-stream",
        body: fs.readFileSync(file),
      });
    });
  }

  function mockBase(overrides: Record<string, (route: import("@playwright/test").Route, url: URL, method: string) => Promise<void> | void>) {
    return async (route: import("@playwright/test").Route) => {
      const req = route.request();
      const url = new URL(req.url());
      const p = url.pathname.replace(/^\/accounts/, "");
      const method = req.method();
      const custom = overrides[p] ?? overrides[p + " " + method];
      if (custom) return custom(route, url, method);
      if (p === "/api/setup/status") return route.fulfill({ json: { configured: true, hasPasskeys: false } });
      if (p === "/api/auth/csrf") return route.fulfill({ json: { csrfToken: "c" } });
      if (p === "/api/auth/refresh") return route.fulfill({ status: 401, json: { error: "Invalid or expired refresh token" } });
      return route.fulfill({ json: {} });
    };
  }

  test("handoff shows a loading plate until client details resolve", async ({ page }) => {
    await serveSpa(page);
    let release!: () => void;
    const gate = new Promise<void>((r) => { release = r; });
    await page.route("**/accounts/api/**", mockBase({
      "/api/oauth/client": async (route) => {
        await gate;
        await route.fulfill({
          json: {
            clientId: "chore-chart",
            name: "Chore Chart",
            redirectUri: "https://ali.example/chores/oauth/callback",
          },
        });
      },
    }));
    await page.goto(`${BASE}/accounts/?return_to=${encodeURIComponent(authorizeURL(BASE))}`);
    await expect(page.getByText("Loading app details…")).toBeVisible();
    await expect(page.getByText("App details didn’t load")).toHaveCount(0);
    await expect(page.getByText("You can still sign in. The next page shows the app’s details before you allow it.")).toHaveCount(0);
    release();
    await expect(page.getByText("Chore Chart wants to use your homelab account.")).toBeVisible();
    await expect(page.getByText("Loading app details…")).toHaveCount(0);
  });

  test("handoff falls back only after the client lookup fails", async ({ page }) => {
    await serveSpa(page);
    await page.route("**/accounts/api/**", mockBase({
      "/api/oauth/client": (route) => route.fulfill({ status: 503, json: { error: "server_error" } }),
    }));
    await page.goto(`${BASE}/accounts/?return_to=${encodeURIComponent(authorizeURL(BASE))}`);
    await expect(page.getByText("App details didn’t load")).toBeVisible();
    await expect(page.getByText("You can still sign in. The next page shows the app’s details before you allow it.")).toBeVisible();
  });

  test("logged-in dev-origin authorize handoff redirects to the authorize URL", async ({ page }) => {
    await serveSpa(page);
    const target = authorizeURL(BASE);
    await page.route("**/accounts/api/**", mockBase({
      "/api/auth/refresh": (route) => route.fulfill({ json: { accessToken: "tok" } }),
    }));
    await page.route("**/accounts/authorize**", (route) =>
      route.fulfill({ contentType: "text/html", body: "<p>AUTHORIZE REACHED</p>" })
    );
    await page.goto(`${BASE}/accounts/?return_to=${encodeURIComponent(target)}`);
    await expect(page.getByText("AUTHORIZE REACHED")).toBeVisible();
  });

  test("connected apps rows show remember state and revoke errors use product copy", async ({ page }) => {
    await serveSpa(page);
    const apps = [
      {
        clientId: "chore-chart",
        name: "Chore Chart",
        redirectUri: "https://ali.example/chores/oauth/callback",
        grantedAt: "2026-11-12T09:14:00Z",
        lastUsedAt: "2026-12-25T08:02:11Z",
        remember: true,
      },
      {
        clientId: "gamebacklog-web",
        name: "Game Backlog",
        redirectUri: "https://ali.example/game-backlog/oauth/callback",
        grantedAt: "2026-12-20T10:00:00Z",
        lastUsedAt: null,
        remember: false,
      },
    ];
    await page.route("**/accounts/api/**", mockBase({
      "/api/auth/refresh": (route) => route.fulfill({ json: { accessToken: "tok" } }),
      "/api/webauthn/credentials": (route) => route.fulfill({ json: [] }),
      "/api/auth/recovery-codes/count": (route) => route.fulfill({ json: { remaining: 8 } }),
      "/api/auth/me": (route) => route.fulfill({ json: { username: "alice", email: "", isAdmin: false } }),
      "/api/auth/email/pending": (route) => route.fulfill({ json: {} }),
      "/api/account/apps GET": (route) => route.fulfill({ json: { apps } }),
      "/api/account/apps/chore-chart DELETE": (route) =>
        route.fulfill({ status: 500, json: { error: "Failed to revoke access" } }),
    }));
    await page.goto(`${BASE}/accounts/`);
    await expect(page.getByText("Connected apps")).toBeVisible();
    await expect(page.getByText("Remembered")).toBeVisible();
    await expect(page.getByText("skips the consent screen next time")).toBeVisible();
    await expect(page.getByText("Asks each time")).toBeVisible();
    await page.getByRole("button", { name: "Revoke Chore Chart" }).click();
    await page.getByRole("button", { name: "Revoke access" }).click();
    await expect(page.getByText("That didn’t go through. Try again.")).toBeVisible();
    await expect(page.getByText("Failed to revoke access")).toHaveCount(0);
  });
});
