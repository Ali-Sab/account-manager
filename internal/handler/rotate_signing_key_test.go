package handler

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"account-manager/internal/auth"
	"account-manager/internal/db"
	"account-manager/internal/keys"
	"account-manager/internal/middleware"

	"github.com/go-chi/chi/v5"
)

var (
	rotateKeyOnce sync.Once
	rotateKeyDir  string
	rotateKeyErr  error
)

func newRotateTestApp(t *testing.T) *App {
	t.Helper()
	app := newTestApp(t)
	rotateKeyOnce.Do(func() {
		rotateKeyDir, rotateKeyErr = os.MkdirTemp("", "am-rotate-test-key-")
		if rotateKeyErr == nil {
			_, rotateKeyErr = keys.Generate(rotateKeyDir)
		}
	})
	if rotateKeyErr != nil {
		t.Fatalf("prepare template key: %v", rotateKeyErr)
	}
	dir := t.TempDir()
	keyDir := filepath.Join(dir, "keys")
	if err := os.MkdirAll(keyDir, 0700); err != nil {
		t.Fatalf("mkdir keys: %v", err)
	}
	for _, name := range []string{"private.pem", "public.pem", "kid"} {
		data, err := os.ReadFile(filepath.Join(rotateKeyDir, "keys", name))
		if err != nil {
			t.Fatalf("read template key %s: %v", name, err)
		}
		mode := os.FileMode(0644)
		if name == "private.pem" {
			mode = 0600
		}
		if err := os.WriteFile(filepath.Join(keyDir, name), data, mode); err != nil {
			t.Fatalf("write key %s: %v", name, err)
		}
	}
	kp, err := keys.Load(dir)
	if err != nil {
		t.Fatalf("keys.Load: %v", err)
	}
	app.Cfg.DataDir = dir
	app.Cfg.DBPath = dir + "/account-manager.db"
	app.Keys = kp
	return app
}

func seedSignoutState(t *testing.T, app *App, username string) {
	t.Helper()
	future := time.Now().Add(time.Hour).UnixMilli()
	if err := db.SaveRefreshToken(app.DB, "browser-session", future, username); err != nil {
		t.Fatalf("SaveRefreshToken: %v", err)
	}
	if err := db.SaveOAuthRefreshToken(app.DB, "oauth-refresh-"+username, "chore-chart", future, username); err != nil {
		t.Fatalf("SaveOAuthRefreshToken: %v", err)
	}
	if err := db.SaveOAuthAuthCode(app.DB, "code-"+username, "chore-chart", "https://ali.example/cb", "", "", future, username); err != nil {
		t.Fatalf("SaveOAuthAuthCode: %v", err)
	}
	if err := db.UpsertOAuthGrant(app.DB, username, "chore-chart", true, time.Now().UnixMilli()); err != nil {
		t.Fatalf("UpsertOAuthGrant: %v", err)
	}
	if err := db.WriteWebAuthnSession(app.DB, "login", "challenge"); err != nil {
		t.Fatalf("WriteWebAuthnSession: %v", err)
	}
}

func countRotateRows(t *testing.T, app *App, table string) int {
	t.Helper()
	var n int
	if err := app.DB.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&n); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return n
}

func TestAdminRotateSigningKey_NonAdminForbidden(t *testing.T) {
	app := newRotateTestApp(t)
	router := buildRouter(app)
	seedAccount(t, app.DB)
	bobToken := seedNonAdminUser(t, app, "bob")

	w := doRequest(t, router, http.MethodPost, "/api/admin/rotate-signing-key",
		jsonBody(t, map[string]string{"password": "pass123"}),
		nil, map[string]string{"Authorization": "Bearer " + bobToken})
	if w.Code != http.StatusForbidden {
		t.Errorf("want 403 for non-admin, got %d: %s", w.Code, w.Body.String())
	}
}

func TestAdminRotateSigningKey_CSRFRequired(t *testing.T) {
	app := newRotateTestApp(t)
	seedAccount(t, app.DB)
	token := seedAccessToken(t, app, "alice")

	r := chi.NewRouter()
	csrf := middleware.DoubleCsrfProtection(app.Cfg.CsrfSecret)
	r.With(mwRequireAuth(app), csrf, app.AdminOnly).Post("/api/admin/rotate-signing-key", app.AdminRotateSigningKey)

	body := jsonBody(t, map[string]string{"password": "password123"})
	w := doRequest(t, r, http.MethodPost, "/api/admin/rotate-signing-key", body,
		nil, map[string]string{"Authorization": "Bearer " + token})
	if w.Code != http.StatusForbidden {
		t.Fatalf("want 403 without CSRF, got %d", w.Code)
	}

	// With a valid CSRF cookie+header the request reaches the handler.
	cw := httptest.NewRecorder()
	cr := httptest.NewRequest(http.MethodGet, "/api/auth/csrf", nil)
	csrfToken := middleware.GenerateCSRFToken(cw, cr, app.Cfg.CsrfSecret, false)
	cookies := cw.Result().Cookies()
	w = doRequest(t, r, http.MethodPost, "/api/admin/rotate-signing-key",
		jsonBody(t, map[string]string{"password": "wrong"}),
		cookies, map[string]string{
			"Authorization": "Bearer " + token,
			"X-CSRF-Token":  csrfToken,
		})
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("want 401 past CSRF with wrong password, got %d: %s", w.Code, w.Body.String())
	}
}

func TestAdminRotateSigningKey_EmptyAndWrongPasswordChangeNothing(t *testing.T) {
	app := newRotateTestApp(t)
	router := buildRouter(app)
	seedAccount(t, app.DB)
	seedSignoutState(t, app, "alice")
	token := seedAccessToken(t, app, "alice")
	before := app.currentKeys().ActiveKID()

	w := doRequest(t, router, http.MethodPost, "/api/admin/rotate-signing-key",
		jsonBody(t, map[string]string{"password": ""}),
		nil, map[string]string{"Authorization": "Bearer " + token})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("want 400 for empty password, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Enter your password to confirm.") {
		t.Errorf("empty password error = %s", w.Body.String())
	}

	w = doRequest(t, router, http.MethodPost, "/api/admin/rotate-signing-key",
		jsonBody(t, map[string]string{"password": "wrong"}),
		nil, map[string]string{"Authorization": "Bearer " + token})
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("want 401 for wrong password, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Incorrect password. Check it and try again.") {
		t.Errorf("wrong password error = %s", w.Body.String())
	}
	if got := app.currentKeys().ActiveKID(); got != before {
		t.Errorf("key rotated on failed password: %s -> %s", before, got)
	}
	if countRotateRows(t, app, "refresh_tokens") == 0 || countRotateRows(t, app, "oauth_grants") == 0 {
		t.Error("sessions or grants were cleared on failed password")
	}
}

func TestAdminRotateSigningKey_RateLimited(t *testing.T) {
	app := newRotateTestApp(t)
	app.Limits = &Limits{RotateKeyAttempts: newLimiter(3)}
	router := buildRouter(app)
	seedAccount(t, app.DB)
	token := seedAccessToken(t, app, "alice")

	for i := 0; i < 3; i++ {
		w := doRequest(t, router, http.MethodPost, "/api/admin/rotate-signing-key",
			jsonBody(t, map[string]string{"password": "wrong"}),
			nil, map[string]string{"Authorization": "Bearer " + token})
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: want 401, got %d", i+1, w.Code)
		}
	}
	w := doRequest(t, router, http.MethodPost, "/api/admin/rotate-signing-key",
		jsonBody(t, map[string]string{"password": "wrong"}),
		nil, map[string]string{"Authorization": "Bearer " + token})
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("want 429 after 3 wrong attempts, got %d", w.Code)
	}
}

func TestAdminRotateSigningKey_Success(t *testing.T) {
	app := newRotateTestApp(t)
	router := buildRouter(app)
	seedAccount(t, app.DB)
	seedNonAdminUser(t, app, "bob")
	seedSignoutState(t, app, "alice")
	seedSignoutState(t, app, "bob")
	oldToken := seedAccessToken(t, app, "alice")
	oldPriv, oldKID := app.signingKey()

	w := doRequest(t, router, http.MethodPost, "/api/admin/rotate-signing-key",
		jsonBody(t, map[string]string{"password": "password123"}),
		nil, map[string]string{"Authorization": "Bearer " + oldToken})
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"ok":true`) {
		t.Errorf("body = %s", w.Body.String())
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	var cleared bool
	for _, c := range w.Result().Cookies() {
		if c.Name == "refreshToken" && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Error("refreshToken cookie was not cleared")
	}

	for _, table := range []string{"refresh_tokens", "oauth_refresh_tokens", "oauth_auth_codes", "oauth_grants", "webauthn_sessions"} {
		if n := countRotateRows(t, app, table); n != 0 {
			t.Errorf("%s still has %d row(s)", table, n)
		}
	}

	kp := app.currentKeys()
	if kp.ActiveKID() == oldKID {
		t.Error("active kid did not change")
	}
	if len(kp.Retired) != 0 || len(kp.PublicKeys()) != 1 {
		t.Errorf("old key was not dropped: %d verification key(s)", len(kp.PublicKeys()))
	}
	if _, err := auth.VerifyAccessAny(app.VerificationKeys(), app.Cfg.JWTIssuer, oldToken); err == nil {
		t.Error("old token still verifies after rotation")
	}
	// Directly signed old-key token must fail too.
	oldTok2, err := auth.SignToken(oldPriv, app.Cfg.JWTIssuer, "alice", "account-manager", time.Minute, oldKID)
	if err != nil {
		t.Fatalf("SignToken: %v", err)
	}
	if _, err := auth.VerifyAccessAny(app.VerificationKeys(), app.Cfg.JWTIssuer, oldTok2); err == nil {
		t.Error("old-key token still verifies")
	}
	newTok, err := auth.SignToken(app.privateKey(), app.Cfg.JWTIssuer, "alice", "account-manager", time.Minute, app.activeKID())
	if err != nil {
		t.Fatalf("SignToken new: %v", err)
	}
	if _, err := auth.VerifyAccessAny(app.VerificationKeys(), app.Cfg.JWTIssuer, newTok); err != nil {
		t.Errorf("new token does not verify: %v", err)
	}

	// The caller's old access token is rejected by the route middleware.
	w = doRequest(t, router, http.MethodGet, "/api/auth/me", nil,
		nil, map[string]string{"Authorization": "Bearer " + oldToken})
	if w.Code != http.StatusUnauthorized {
		t.Errorf("old token on /api/auth/me: want 401, got %d", w.Code)
	}
}
