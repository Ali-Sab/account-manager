// Map the API's terse auth strings to the product copy. Keep rate-limit and
// transport messages from api.ts unchanged.
export function isTransportMessage(msg: string): boolean {
  return /^(too many attempts|request timed out|network error|server error|unexpected error)/i.test(msg);
}

export function mapLoginError(raw: string): string {
  if (isTransportMessage(raw)) return raw;
  if (/invalid credentials/i.test(raw)) return "Incorrect username or password.";
  return raw;
}

export function mapTotpError(raw: string): string {
  if (isTransportMessage(raw)) return raw;
  if (/invalid mfa code|invalid token/i.test(raw)) {
    return "That code didn’t work. Codes change every 30 seconds — try the current one.";
  }
  return raw;
}

export function mapRecoveryError(raw: string): string {
  if (isTransportMessage(raw)) return raw;
  if (/invalid recovery code|no recovery codes|invalid token/i.test(raw)) {
    return "That recovery code didn’t work. Check it for typos — each code works once.";
  }
  return raw;
}

export function mapResetError(raw: string): { expired?: boolean; message: string } {
  if (isTransportMessage(raw)) return { message: raw };
  if (/invalid or expired reset link/i.test(raw)) {
    return { expired: true, message: "This reset link has expired or was already used." };
  }
  if (/invalid authenticator code/i.test(raw)) {
    return { message: "That code didn’t work. Codes change every 30 seconds — try the current one." };
  }
  return { message: raw };
}

export function mapSetupCodeError(raw: string): string {
  if (isTransportMessage(raw)) return raw;
  if (/invalid totp code/i.test(raw)) {
    return "That code didn’t work. Codes change every 30 seconds — try the current one.";
  }
  return raw;
}
