// Return address after sign-in: only https addresses on this host and an allowed port.
// Pure function test: no browser.
import { test, expect } from "@playwright/test";
import { returnTarget, parseAuthorizeTarget, authorizeTargetFromSearch } from "../src/returnTo";

const HOST = "h.example";
const q = (v: string) => `?return_to=${encodeURIComponent(v)}`;

test.describe("returnTarget", () => {
  test("accepts https on this host and port 8444", () => {
    const u = "https://h.example:8444/a/b?c=1";
    expect(returnTarget(q(u), HOST)).toBe(u);
  });

  test("ignores other query parameters", () => {
    const u = "https://h.example:8444/a/b?c=1";
    expect(returnTarget(`?x=1&return_to=${encodeURIComponent(u)}`, HOST)).toBe(u);
  });

  test("returns null when missing", () => {
    expect(returnTarget("", HOST)).toBeNull();
    expect(returnTarget("?other=1", HOST)).toBeNull();
  });

  const rejected: Record<string, string> = {
    "http scheme": "http://h.example:8444/",
    "other host": "https://other.example:8444/",
    "host with extra suffix": "https://h.example.evil.com:8444/",
    "port 443 (none)": "https://h.example/",
    "port 10000": "https://h.example:10000/",
    "protocol-relative": "//h.example:8444/",
    relative: "/relative",
    "javascript scheme": "javascript:alert(1)",
    "userinfo": "https://u:p@h.example:8444/",
    "host after at-sign": "https://h.example:8444@evil.com/",
  };
  for (const [name, value] of Object.entries(rejected)) {
    test(`rejects ${name}`, () => {
      expect(returnTarget(q(value), HOST)).toBeNull();
    });
  }

  test("normalises a leading-zero port", () => {
    expect(returnTarget(q("https://h.example:08444/x"), HOST)).toBe("https://h.example:8444/x");
  });

  test("normalises an uppercase host", () => {
    expect(returnTarget(q("https://H.EXAMPLE:8444/p"), HOST)).toBe("https://h.example:8444/p");
  });

  test("normalises a percent-encoded dot in the host", () => {
    expect(returnTarget(q("https://h%2Eexample:8444/"), HOST)).toBe("https://h.example:8444/");
  });

  test("rejects a host with a trailing dot", () => {
    expect(returnTarget(q("https://h.example.:8444/"), HOST)).toBeNull();
  });

  test("rejects username-only userinfo", () => {
    expect(returnTarget(q("https://u@h.example:8444/"), HOST)).toBeNull();
  });

  // The WHATWG parser reads a backslash as a slash in https addresses,
  // so the part after it is a path on this host, not userinfo.
  test("keeps the host for backslash forms", () => {
    expect(returnTarget(q("https:\\\\h.example:8444\\@evil.com"), HOST)).toBe("https://h.example:8444/@evil.com");
    expect(returnTarget(q("https://h.example:8444\\@evil.com/"), HOST)).toBe("https://h.example:8444/@evil.com/");
  });

  test("returns null when longer than 2048", () => {
    const long = "https://h.example:8444/" + "a".repeat(2048);
    expect(long.length).toBeGreaterThan(2048);
    expect(returnTarget(q(long), HOST)).toBeNull();
  });
});

test.describe("returnTarget — authorize handoff", () => {
  const auth = (qs = "client_id=chore-chart&redirect_uri=https%3A%2F%2Fh.example%2Fcb") =>
    `https://h.example/accounts/authorize?${qs}`;
  const q = (v: string) => `?return_to=${encodeURIComponent(v)}`;

  test("accepts a same-host https authorize URL with client_id and redirect_uri", () => {
    const u = auth() + "&response_type=code&code_challenge=abc&code_challenge_method=S256";
    expect(returnTarget(q(u), HOST)).toBe(u);
  });

  test("normalises the authorize URL href", () => {
    expect(returnTarget(q("https://H.EXAMPLE:443/accounts/authorize?client_id=c&redirect_uri=x"), HOST))
      .toBe("https://h.example/accounts/authorize?client_id=c&redirect_uri=x");
  });

  test("accepts same-origin http localhost in dev/e2e", () => {
    const u = "http://localhost:4001/accounts/authorize?client_id=c&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcb";
    expect(returnTarget(q(u), "localhost", "http://localhost:4001")).toBe(u);
  });

  test("parses client_id and redirect_uri for the handoff", () => {
    const raw = auth();
    expect(parseAuthorizeTarget(raw, HOST)).toEqual({
      url: raw,
      clientId: "chore-chart",
      redirectUri: "https://h.example/cb",
    });
    expect(authorizeTargetFromSearch(q(raw), HOST)).toEqual({
      url: raw,
      clientId: "chore-chart",
      redirectUri: "https://h.example/cb",
    });
  });

  const rejected: Record<string, string> = {
    "wrong path /accounts/authorize/x": "https://h.example/accounts/authorize/x?client_id=c&redirect_uri=x",
    "other host": "https://other.example/accounts/authorize?client_id=c&redirect_uri=x",
    "port 443 vs different origin": "https://h.example:9443/accounts/authorize?client_id=c&redirect_uri=x",
    "http non-localhost": "http://h.example/accounts/authorize?client_id=c&redirect_uri=x",
    "missing client_id": "https://h.example/accounts/authorize?redirect_uri=x",
    "missing redirect_uri": "https://h.example/accounts/authorize?client_id=c",
    "empty client_id": "https://h.example/accounts/authorize?client_id=&redirect_uri=x",
    "userinfo": "https://u@h.example/accounts/authorize?client_id=c&redirect_uri=x",
    "other /accounts path": "https://h.example/accounts/account?client_id=c&redirect_uri=x",
  };
  for (const [name, value] of Object.entries(rejected)) {
    test(`rejects authorize URL: ${name}`, () => {
      expect(returnTarget(q(value), HOST)).toBeNull();
      expect(parseAuthorizeTarget(value, HOST)).toBeNull();
    });
  }

  test("rejects same-origin http on a different port", () => {
    const u = "http://localhost:4002/accounts/authorize?client_id=c&redirect_uri=x";
    expect(returnTarget(q(u), "localhost", "http://localhost:4001")).toBeNull();
  });

  test("authorize URL longer than 2048 is rejected", () => {
    const long = auth("client_id=" + "a".repeat(2100) + "&redirect_uri=x");
    expect(returnTarget(q(long), HOST)).toBeNull();
  });
});
