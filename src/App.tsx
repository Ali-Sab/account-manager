import { useEffect } from "react";
import { AuthProvider, useAuth } from "./context/AuthContext";
import { LoginScreen }          from "./screens/LoginScreen";
import { SetupScreen }          from "./screens/SetupScreen";
import { AccountScreen }        from "./screens/AccountScreen";
import { InviteScreen }         from "./screens/InviteScreen";
import { ResetPasswordScreen }  from "./screens/ResetPasswordScreen";
import { EmailVerifyScreen }    from "./screens/EmailVerifyScreen";
import { returnTarget }         from "./returnTo";

function AppInner() {
  const { currentScreen, setScreen } = useAuth();

  const params = new URLSearchParams(window.location.search);
  const target = returnTarget(window.location.search, window.location.hostname);
  const tokenFlow = params.has("invite") || params.has("reset") || params.has("verify-email");
  // The invite, reset and verify-email screens must finish first, so they skip the return redirect.
  useEffect(() => {
    if (currentScreen === "account" && target && !tokenFlow) window.location.replace(target);
  }, [currentScreen, target, tokenFlow]);

  // Check for invite token in URL on initial render.
  const inviteToken = params.get("invite");

  const verifyEmailToken = params.get("verify-email");
  if (verifyEmailToken) {
    return (
      <EmailVerifyScreen
        token={verifyEmailToken}
        onDone={() => {
          window.history.replaceState({}, "", window.location.pathname);
          setScreen("account");
        }}
      />
    );
  }

  const resetToken = params.get("reset");
  if (resetToken) {
    return (
      <ResetPasswordScreen
        token={resetToken}
        onDone={() => window.location.replace(window.location.pathname)}
      />
    );
  }

  if (inviteToken) {
    return (
      <InviteScreen
        token={inviteToken}
        onDone={() => window.location.replace(window.location.pathname)}
      />
    );
  }

  if (currentScreen === "loading" || (currentScreen === "account" && target)) {
    return (
      <div className="spinner-screen">
        <div className="spinner" />
      </div>
    );
  }
  if (currentScreen === "setup")   return <SetupScreen />;
  if (currentScreen === "login")   return <LoginScreen />;
  return <AccountScreen />;
}

export function App() {
  return (
    <AuthProvider>
      <AppInner />
    </AuthProvider>
  );
}
