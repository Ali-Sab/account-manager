// Return address after sign-in: only https addresses on this host and an allowed port.
// Pure function test: no browser.
import { test, expect } from "@playwright/test";
import { returnTarget } from "../src/returnTo";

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
