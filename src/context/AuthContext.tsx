import { createContext, useContext, useEffect, useState, ReactNode } from "react";
import { api, clearSession, fetchCsrfToken, setAccessToken, setCsrfToken } from "../api";

type Screen = "loading" | "setup" | "login" | "account";

interface AuthContextValue {
  currentScreen: Screen;
  loginHasPasskeys: boolean;
  notice: string;
  login: (accessToken: string, csrfToken?: string) => void;
  logout: () => Promise<void>;
  emergencyLogout: () => void;
  clearNotice: () => void;
  setScreen: (s: Screen) => void;
  reboot: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);
const NOTICE_KEY = "am-signout-notice";

function readNotice(): string {
  try { return window.sessionStorage.getItem(NOTICE_KEY) ?? ""; } catch { return ""; }
}

function writeNotice(value: string) {
  try {
    if (value) window.sessionStorage.setItem(NOTICE_KEY, value);
    else window.sessionStorage.removeItem(NOTICE_KEY);
  } catch { /* storage unavailable */ }
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [currentScreen, setCurrentScreen] = useState<Screen>("loading");
  const [loginHasPasskeys, setLoginHasPasskeys] = useState(false);
  const [notice, setNotice] = useState(readNotice);

  useEffect(() => { boot(); }, []); // eslint-disable-line react-hooks/exhaustive-deps

  async function boot() {
    try {
      const status = await api("GET", "/api/setup/status", undefined, false);
      if (!status.configured) { setCurrentScreen("setup"); return; }

      setLoginHasPasskeys(!!status.hasPasskeys);
      await fetchCsrfToken();

      const data = await api("POST", "/api/auth/refresh", undefined, false);
      if (typeof data.accessToken === "string") {
        setAccessToken(data.accessToken);
        setCurrentScreen("account");
      } else {
        setCurrentScreen("login");
      }
    } catch {
      setCurrentScreen("login");
    }
  }

  function login(accessToken: string, csrfToken?: string) {
    setAccessToken(accessToken);
    if (csrfToken) setCsrfToken(csrfToken);
    setNotice("");
    writeNotice("");
    setCurrentScreen("account");
  }

  async function logout() {
    await api("POST", "/api/auth/logout").catch(() => {});
    setAccessToken(null);
    setCsrfToken(null);
    setNotice("");
    writeNotice("");
    setCurrentScreen("login");
  }

  // The kill switch invalidated the caller's session too: clear local auth
  // state without a server call and show the neutral signed-out notice. The
  // notice survives a reload or handoff navigation until the next sign-in try.
  function emergencyLogout() {
    const message = "Everyone is signed out. Sign in again to continue.";
    clearSession();
    setNotice(message);
    writeNotice(message);
    setCurrentScreen("login");
  }

  function clearNotice() {
    setNotice("");
    writeNotice("");
  }

  return (
    <AuthContext.Provider value={{
      currentScreen, loginHasPasskeys, notice, login, logout, emergencyLogout, clearNotice,
      setScreen: setCurrentScreen, reboot: boot,
    }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
