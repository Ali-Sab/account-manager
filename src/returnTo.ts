const RETURN_PORTS: readonly string[] = ["8444"];

// Address to go to after sign-in, or null.
// Only https on this host and an allowed port.
export function returnTarget(search: string, hostname: string): string | null {
  const raw = new URLSearchParams(search).get("return_to");
  if (!raw || raw.length > 2048) return null;
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  if (url.protocol !== "https:") return null;
  if (url.hostname !== hostname) return null;
  if (url.username !== "" || url.password !== "") return null;
  if (!RETURN_PORTS.includes(url.port)) return null;
  return url.href;
}
