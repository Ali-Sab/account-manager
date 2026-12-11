// Session check: the endpoint local services use to learn who a browser is.
import { test, expect, request as pwRequest } from "@playwright/test";
import { apiSetup, apiLogin, apiCreateUser, BASE } from "./helpers";

const PATH = `${BASE}/api/internal/session`;

test.describe("Session check", () => {
  test("no cookie returns 401", async ({ request }) => {
    expect((await request.get(PATH)).status()).toBe(401);
  });

  test("admin session returns 200 admin true, then 401 after logout", async ({ request }) => {
    const account = await apiSetup(request, BASE);
    const session = await apiLogin(request, BASE, account.username, account.password, account.totpSecret);

    const ok = await request.get(PATH);
    expect(ok.status()).toBe(200);
    expect(await ok.json()).toEqual({ admin: true });
    expect(ok.headers()["cache-control"]).toBe("no-store");

    const out = await request.post(`${BASE}/api/auth/logout`, {
      headers: { "X-CSRF-Token": session.csrfToken },
    });
    expect(out.ok()).toBe(true);
    expect((await request.get(PATH)).status()).toBe(401);
  });

  test("signed-in non-admin returns 403", async ({ request }) => {
    const account = await apiSetup(request, BASE);
    const admin = await apiLogin(request, BASE, account.username, account.password, account.totpSecret);
    const user = await apiCreateUser(request, BASE, admin.accessToken, "sessionuser", "UserPass123!");

    const ctx = await pwRequest.newContext();
    try {
      await apiLogin(ctx, BASE, user.username, user.password, user.totpSecret);
      expect((await ctx.get(PATH)).status()).toBe(403);
    } finally {
      await ctx.dispose();
    }
  });
});
