const RETURN_PORTS: readonly string[] = ["8444"];

export interface AuthorizeTarget {
  url: string;
  clientId: string;
  redirectUri: string;
}

function parseRaw(raw: string | null): URL | null {
  if (!raw || raw.length > 2048) return null;
  try {
    return new URL(raw);
  } catch {
    return null;
  }
}

function basicAllowed(url: URL, hostname: string): boolean {
  return url.hostname === hostname && url.username === "" && url.password === "";
}

// The authorize URL allowlist: same hostname, no userinfo, ≤ 2048 chars,
// https (or the current page's origin for dev/e2e), no explicit port unless it
// is the page's origin, exact path /accounts/authorize, and non-empty
// client_id + redirect_uri.
function authorizeMatch(raw: string | null, hostname: string, origin?: string): AuthorizeTarget | null {
  const url = parseRaw(raw);
  if (!url || !basicAllowed(url, hostname)) return null;
  const pageOrigin = origin ?? `https://${hostname}`;
  const sameOrigin = url.origin === pageOrigin;
  if (url.protocol !== "https:" && !sameOrigin) return null;
  if (url.port !== "" && !sameOrigin) return null;
  if (url.pathname !== "/accounts/authorize") return null;
  const clientId = url.searchParams.get("client_id") ?? "";
  const redirectUri = url.searchParams.get("redirect_uri") ?? "";
  if (!clientId || !redirectUri) return null;
  return { url: url.href, clientId, redirectUri };
}

// Address to go to after sign-in, or null.
// Accepts the https :8444 return rule and a same-host /accounts/authorize URL.
export function returnTarget(search: string, hostname: string, origin?: string): string | null {
  const raw = new URLSearchParams(search).get("return_to");
  const auth = authorizeMatch(raw, hostname, origin);
  if (auth) return auth.url;
  const url = parseRaw(raw);
  if (!url || !basicAllowed(url, hostname)) return null;
  if (url.protocol !== "https:") return null;
  if (!RETURN_PORTS.includes(url.port)) return null;
  return url.href;
}

export function parseAuthorizeTarget(raw: string, hostname: string, origin?: string): AuthorizeTarget | null {
  return authorizeMatch(raw, hostname, origin);
}

export function authorizeTargetFromSearch(search: string, hostname: string, origin?: string): AuthorizeTarget | null {
  return authorizeMatch(new URLSearchParams(search).get("return_to"), hostname, origin);
}
