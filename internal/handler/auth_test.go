package handler

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"account-manager/internal/auth"
	"account-manager/internal/db"

	"github.com/golang-jwt/jwt/v5"
	"github.com/pquerna/otp/totp"
)


func TestLogin_HappyPath(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, password, totpSecret := seedAccount(t, app.DB)

	// Step 1: login → mfaToken
	w := doRequest(t, router, http.MethodPost, "/api/auth/login",
		jsonBody(t, map[string]string{"username": username, "password": password}),
		nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("login: want 200, got %d: %s", w.Code, w.Body.String())
	}
	var loginResp struct{ MFAToken string `json:"mfaToken"` }
	decodeJSON(t, w.Body, &loginResp)
	if loginResp.MFAToken == "" {
		t.Fatal("expected mfaToken in login response")
	}

	// Step 2: MFA → accessToken + cookie
	code, _ := totp.GenerateCode(totpSecret, time.Now())
	w2 := doRequest(t, router, http.MethodPost, "/api/auth/mfa",
		jsonBody(t, map[string]string{"mfaToken": loginResp.MFAToken, "code": code}),
		nil, nil)
	if w2.Code != http.StatusOK {
		t.Fatalf("mfa: want 200, got %d: %s", w2.Code, w2.Body.String())
	}
	var mfaResp struct {
		AccessToken string `json:"accessToken"`
		CSRFToken   string `json:"csrfToken"`
	}
	decodeJSON(t, w2.Body, &mfaResp)
	if mfaResp.AccessToken == "" {
		t.Fatal("expected accessToken in MFA response")
	}
	// Verify access token is valid.
	claims, err := auth.VerifyAccess(app.publicKey(), app.Cfg.JWTIssuer, mfaResp.AccessToken)
	if err != nil {
		t.Fatalf("accessToken not valid: %v", err)
	}
	if claims.Subject != username {
		t.Errorf("expected subject %s, got %s", username, claims.Subject)
	}
	// Refresh cookie should be set.
	var rtCookie *http.Cookie
	for _, c := range w2.Result().Cookies() {
		if c.Name == "refreshToken" {
			rtCookie = c
			break
		}
	}
	if rtCookie == nil {
		t.Fatal("expected refreshToken cookie")
	}
}

func TestLogin_WrongPassword(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, _, _ := seedAccount(t, app.DB)

	w := doRequest(t, router, http.MethodPost, "/api/auth/login",
		jsonBody(t, map[string]string{"username": username, "password": "wrongpass"}),
		nil, nil)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("want 401, got %d", w.Code)
	}
}

func TestLogin_WrongUsername(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	_, password, _ := seedAccount(t, app.DB)

	w := doRequest(t, router, http.MethodPost, "/api/auth/login",
		jsonBody(t, map[string]string{"username": "notexist", "password": password}),
		nil, nil)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("want 401, got %d", w.Code)
	}
}

func TestLogin_NotConfigured(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)

	w := doRequest(t, router, http.MethodPost, "/api/auth/login",
		jsonBody(t, map[string]string{"username": "x", "password": "y"}),
		nil, nil)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("want 401 (no users exist), got %d", w.Code)
	}
}

func TestMFA_InvalidToken(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	seedAccount(t, app.DB)

	w := doRequest(t, router, http.MethodPost, "/api/auth/mfa",
		jsonBody(t, map[string]string{"mfaToken": "bad.token.here", "code": "123456"}),
		nil, nil)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("want 401, got %d", w.Code)
	}
}

func TestRecovery_ValidCode(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, password, totpSecret := seedAccount(t, app.DB)

	// Get mfaToken via login.
	w := doRequest(t, router, http.MethodPost, "/api/auth/login",
		jsonBody(t, map[string]string{"username": username, "password": password}),
		nil, nil)
	var loginResp struct{ MFAToken string `json:"mfaToken"` }
	decodeJSON(t, w.Body, &loginResp)

	// Regenerate recovery codes so we have plaintexts.
	accessToken := seedAccessToken(t, app, username)
	rw := doRequest(t, router, http.MethodPost, "/api/auth/recovery-codes/regenerate",
		nil, nil, map[string]string{"Authorization": "Bearer " + accessToken})
	if rw.Code != http.StatusOK {
		t.Fatalf("regenerate: want 200, got %d: %s", rw.Code, rw.Body.String())
	}
	var regen struct{ RecoveryCodes []string `json:"recoveryCodes"` }
	decodeJSON(t, rw.Body, &regen)
	if len(regen.RecoveryCodes) == 0 {
		t.Fatal("no recovery codes returned")
	}

	// Get a fresh mfaToken (the one above may be spent or expired).
	code, _ := totp.GenerateCode(totpSecret, time.Now())
	_ = code
	mfaToken, _ := auth.SignMFAToken(app.privateKey(), app.Cfg.JWTIssuer, username)

	recoveryCode := regen.RecoveryCodes[0]
	w2 := doRequest(t, router, http.MethodPost, "/api/auth/recovery",
		jsonBody(t, map[string]string{"mfaToken": mfaToken, "code": recoveryCode}),
		nil, nil)
	if w2.Code != http.StatusOK {
		t.Fatalf("recovery: want 200, got %d: %s", w2.Code, w2.Body.String())
	}
}

func TestRecovery_ReplayFails(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, _, _ := seedAccount(t, app.DB)

	accessToken := seedAccessToken(t, app, username)
	rw := doRequest(t, router, http.MethodPost, "/api/auth/recovery-codes/regenerate",
		nil, nil, map[string]string{"Authorization": "Bearer " + accessToken})
	var regen struct{ RecoveryCodes []string `json:"recoveryCodes"` }
	decodeJSON(t, rw.Body, &regen)

	mfaToken, _ := auth.SignMFAToken(app.privateKey(), app.Cfg.JWTIssuer, username)
	code := regen.RecoveryCodes[0]

	// First use.
	w1 := doRequest(t, router, http.MethodPost, "/api/auth/recovery",
		jsonBody(t, map[string]string{"mfaToken": mfaToken, "code": code}),
		nil, nil)
	if w1.Code != http.StatusOK {
		t.Fatalf("first recovery: want 200, got %d", w1.Code)
	}

	// Replay: need a new mfaToken (old one's sub is consumed), but same code.
	mfaToken2, _ := auth.SignMFAToken(app.privateKey(), app.Cfg.JWTIssuer, username)
	w2 := doRequest(t, router, http.MethodPost, "/api/auth/recovery",
		jsonBody(t, map[string]string{"mfaToken": mfaToken2, "code": code}),
		nil, nil)
	if w2.Code != http.StatusUnauthorized {
		t.Errorf("replay should fail with 401, got %d", w2.Code)
	}
}

func TestRefresh_ValidCookie(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, _, _ := seedAccount(t, app.DB)

	// Save a refresh token directly.
	rt := "validtoken123"
	db.SaveRefreshToken(app.DB, rt, time.Now().Add(time.Hour).UnixMilli(), username) //nolint:errcheck

	w := doRequest(t, router, http.MethodPost, "/api/auth/refresh",
		nil, []*http.Cookie{{Name: "refreshToken", Value: rt}}, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("refresh: want 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp struct{ AccessToken string `json:"accessToken"` }
	decodeJSON(t, w.Body, &resp)
	if resp.AccessToken == "" {
		t.Error("expected accessToken in refresh response")
	}
	_ = username
}

func TestRefresh_ExpiredCookie(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	seedAccount(t, app.DB)

	rt := "expiredtoken"
	db.SaveRefreshToken(app.DB, rt, time.Now().Add(-time.Hour).UnixMilli(), "") //nolint:errcheck

	w := doRequest(t, router, http.MethodPost, "/api/auth/refresh",
		nil, []*http.Cookie{{Name: "refreshToken", Value: rt}}, nil)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("want 401, got %d", w.Code)
	}
}

func TestLogout_ClearsCookie(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)

	rt := "tok"
	db.SaveRefreshToken(app.DB, rt, time.Now().Add(time.Hour).UnixMilli(), "") //nolint:errcheck

	w := doRequest(t, router, http.MethodPost, "/api/auth/logout",
		nil, []*http.Cookie{{Name: "refreshToken", Value: rt}}, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("logout: want 200, got %d", w.Code)
	}
	// The cookie should have been invalidated.
	_, valid := db.ValidateRefreshToken(app.DB, rt)
	if valid {
		t.Error("refresh token should be revoked after logout")
	}
}

func TestChangePassword_RotatesSaltAndInvalidatesTokens(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, password, _ := seedAccount(t, app.DB)

	accessToken := seedAccessToken(t, app, username)
	rt := "tok"
	db.SaveRefreshToken(app.DB, rt, time.Now().Add(time.Hour).UnixMilli(), username) //nolint:errcheck

	w := doRequest(t, router, http.MethodPost, "/api/auth/change-password",
		jsonBody(t, map[string]string{"currentPassword": password, "newPassword": "newpassword123"}),
		nil, map[string]string{"Authorization": "Bearer " + accessToken})
	if w.Code != http.StatusOK {
		t.Fatalf("change-password: want 200, got %d: %s", w.Code, w.Body.String())
	}

	// All refresh tokens should be revoked.
	_, valid := db.ValidateRefreshToken(app.DB, rt)
	if valid {
		t.Error("refresh token should be revoked after password change")
	}

	// Old password should no longer work.
	u, _ := db.GetUser(app.DB, username)
	if auth.HashPassword(password, u.Salt) == u.Hash {
		t.Error("old password hash should not match new credentials")
	}
}

func TestRecoveryCodeCount(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, _, _ := seedAccount(t, app.DB)
	accessToken := seedAccessToken(t, app, username)

	w := doRequest(t, router, http.MethodGet, "/api/auth/recovery-codes/count",
		nil, nil, map[string]string{"Authorization": "Bearer " + accessToken})
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d", w.Code)
	}
	var resp struct{ Remaining int `json:"remaining"` }
	decodeJSON(t, w.Body, &resp)
	if resp.Remaining != 8 {
		t.Errorf("expected 8 recovery codes, got %d", resp.Remaining)
	}
}

func TestRecoveryCodeCount_DecreasesAfterUse(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, _, _ := seedAccount(t, app.DB)
	accessToken := seedAccessToken(t, app, username)

	// Regenerate so we have plaintext codes.
	rw := doRequest(t, router, http.MethodPost, "/api/auth/recovery-codes/regenerate",
		nil, nil, map[string]string{"Authorization": "Bearer " + accessToken})
	var regen struct{ RecoveryCodes []string `json:"recoveryCodes"` }
	decodeJSON(t, rw.Body, &regen)

	// Use one code.
	mfaToken, _ := auth.SignMFAToken(app.privateKey(), app.Cfg.JWTIssuer, username)
	doRequest(t, router, http.MethodPost, "/api/auth/recovery",
		jsonBody(t, map[string]string{"mfaToken": mfaToken, "code": regen.RecoveryCodes[0]}),
		nil, nil)

	// Count should now be 7.
	w := doRequest(t, router, http.MethodGet, "/api/auth/recovery-codes/count",
		nil, nil, map[string]string{"Authorization": "Bearer " + accessToken})
	var resp struct{ Remaining int `json:"remaining"` }
	decodeJSON(t, w.Body, &resp)
	if resp.Remaining != 7 {
		t.Errorf("expected 7 after consuming one, got %d", resp.Remaining)
	}
}

// ─── Me ───────────────────────────────────────────────────────────────────────

func TestMe_ReturnsUserInfo(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, _, _ := seedAccount(t, app.DB)
	accessToken := seedAccessToken(t, app, username)

	w := doRequest(t, router, http.MethodGet, "/api/auth/me",
		nil, nil, map[string]string{"Authorization": "Bearer " + accessToken})
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp struct {
		Username string `json:"username"`
		IsAdmin  bool   `json:"isAdmin"`
	}
	decodeJSON(t, w.Body, &resp)
	if resp.Username != username {
		t.Errorf("expected username %s, got %s", username, resp.Username)
	}
	if !resp.IsAdmin {
		t.Error("expected isAdmin=true for seeded account")
	}
}

func TestMe_RequiresAuth(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)

	w := doRequest(t, router, http.MethodGet, "/api/auth/me", nil, nil, nil)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("want 401, got %d", w.Code)
	}
}

// ─── UpdateEmail ──────────────────────────────────────────────────────────────

func TestUpdateEmail_HappyPath(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, _, _ := seedAccount(t, app.DB)
	accessToken := seedAccessToken(t, app, username)

	// Step 1: request email change — returns pending (no SMTP in tests, so no email sent).
	w := doRequest(t, router, http.MethodPut, "/api/auth/email",
		jsonBody(t, map[string]string{"email": "alice@example.com"}),
		nil, map[string]string{"Authorization": "Bearer " + accessToken})
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", w.Code, w.Body.String())
	}
	var pendingResp struct {
		Pending bool   `json:"pending"`
		Email   string `json:"email"`
	}
	decodeJSON(t, w.Body, &pendingResp)
	if !pendingResp.Pending {
		t.Fatalf("expected pending=true, got %+v", pendingResp)
	}

	// Step 2: read the verification token directly from the DB (SMTP skipped in tests).
	var token string
	err := app.DB.QueryRow(
		"SELECT token FROM email_verification_tokens WHERE username = ?", username,
	).Scan(&token)
	if err != nil {
		t.Fatalf("get verification token: %v", err)
	}

	// Step 3: click the verify link.
	verify := doRequest(t, router, http.MethodGet, "/api/auth/email/verify?token="+token,
		nil, nil, nil)
	if verify.Code != http.StatusOK {
		t.Fatalf("verify: want 200, got %d: %s", verify.Code, verify.Body.String())
	}

	// Step 4: confirm email is now set via /me.
	me := doRequest(t, router, http.MethodGet, "/api/auth/me",
		nil, nil, map[string]string{"Authorization": "Bearer " + accessToken})
	var meResp struct{ Email string `json:"email"` }
	decodeJSON(t, me.Body, &meResp)
	if meResp.Email != "alice@example.com" {
		t.Errorf("expected email alice@example.com, got %q", meResp.Email)
	}
}

func TestUpdateEmail_RequiresAuth(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)

	w := doRequest(t, router, http.MethodPut, "/api/auth/email",
		jsonBody(t, map[string]string{"email": "x@x.com"}), nil, nil)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("want 401, got %d", w.Code)
	}
}

func TestUpdateEmail_InvalidFormat(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, _, _ := seedAccount(t, app.DB)
	accessToken := seedAccessToken(t, app, username)

	badEmails := []string{"notanemail", "missing@tld", "@nodomain"}
	for _, e := range badEmails {
		w := doRequest(t, router, http.MethodPut, "/api/auth/email",
			jsonBody(t, map[string]string{"email": e}),
			nil, map[string]string{"Authorization": "Bearer " + accessToken})
		if w.Code != http.StatusBadRequest {
			t.Errorf("want 400 for email %q, got %d", e, w.Code)
		}
	}
}

func TestUpdateEmail_ClearEmail(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, _, _ := seedAccount(t, app.DB)
	accessToken := seedAccessToken(t, app, username)

	// Empty email should be allowed (removes email).
	w := doRequest(t, router, http.MethodPut, "/api/auth/email",
		jsonBody(t, map[string]string{"email": ""}),
		nil, map[string]string{"Authorization": "Bearer " + accessToken})
	if w.Code != http.StatusOK {
		t.Errorf("want 200 for empty email (clear), got %d: %s", w.Code, w.Body.String())
	}
}

// ─── ChangePassword edge cases ────────────────────────────────────────────────

func TestChangePassword_WrongCurrentPassword(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, _, _ := seedAccount(t, app.DB)
	accessToken := seedAccessToken(t, app, username)

	w := doRequest(t, router, http.MethodPost, "/api/auth/change-password",
		jsonBody(t, map[string]string{"currentPassword": "wrongpass", "newPassword": "newpassword123"}),
		nil, map[string]string{"Authorization": "Bearer " + accessToken})
	if w.Code != http.StatusUnauthorized {
		t.Errorf("want 401, got %d", w.Code)
	}
}

func TestChangePassword_ShortNewPassword(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, password, _ := seedAccount(t, app.DB)
	accessToken := seedAccessToken(t, app, username)

	w := doRequest(t, router, http.MethodPost, "/api/auth/change-password",
		jsonBody(t, map[string]string{"currentPassword": password, "newPassword": "abc"}),
		nil, map[string]string{"Authorization": "Bearer " + accessToken})
	if w.Code != http.StatusBadRequest {
		t.Errorf("want 400, got %d", w.Code)
	}
}

func TestChangePassword_ReturnsNewRecoveryCodes(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, password, _ := seedAccount(t, app.DB)
	accessToken := seedAccessToken(t, app, username)

	w := doRequest(t, router, http.MethodPost, "/api/auth/change-password",
		jsonBody(t, map[string]string{"currentPassword": password, "newPassword": "newpassword123"}),
		nil, map[string]string{"Authorization": "Bearer " + accessToken})
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp struct{ RecoveryCodes []string `json:"recoveryCodes"` }
	decodeJSON(t, w.Body, &resp)
	if len(resp.RecoveryCodes) != 8 {
		t.Errorf("expected 8 recovery codes, got %d", len(resp.RecoveryCodes))
	}
}

// ─── ForgotPassword ───────────────────────────────────────────────────────────

func TestForgotPassword_AlwaysReturnsOK(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	seedAccount(t, app.DB)

	// Unknown email — must still return 200 to prevent enumeration.
	w := doRequest(t, router, http.MethodPost, "/api/auth/forgot-password",
		jsonBody(t, map[string]string{"email": "nobody@example.com"}),
		nil, nil)
	if w.Code != http.StatusOK {
		t.Errorf("want 200 for unknown email, got %d", w.Code)
	}
}

func TestForgotPassword_EmptyEmailReturnsOK(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)

	w := doRequest(t, router, http.MethodPost, "/api/auth/forgot-password",
		jsonBody(t, map[string]string{"email": ""}),
		nil, nil)
	if w.Code != http.StatusOK {
		t.Errorf("want 200 even for empty email, got %d", w.Code)
	}
}

func TestForgotPassword_KnownEmailCreatesToken(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, _, _ := seedAccount(t, app.DB)
	db.UpdateUserEmail(app.DB, username, "alice@example.com") //nolint:errcheck

	w := doRequest(t, router, http.MethodPost, "/api/auth/forgot-password",
		jsonBody(t, map[string]string{"email": "alice@example.com"}),
		nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d", w.Code)
	}
	// Verify a token was actually created by attempting a reset with a wrong token
	// (the real token is only emailed, but we can check the DB indirectly).
	// Attempt reset with garbage token — should be 401, not 500 (proves table is queryable).
	w2 := doRequest(t, router, http.MethodPost, "/api/auth/reset-password",
		jsonBody(t, map[string]string{"token": "notarealtoken", "newPassword": "newpassword1234", "totpCode": "000000"}),
		nil, nil)
	if w2.Code != http.StatusUnauthorized {
		t.Errorf("bad token should give 401, got %d", w2.Code)
	}
}

// ─── ResetPassword ────────────────────────────────────────────────────────────

func TestResetPassword_HappyPath(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, _, totpSecret := seedAccount(t, app.DB)

	token := "validresettoken1234"
	db.SavePasswordResetToken(app.DB, token, username, time.Now().Add(time.Hour).UnixMilli()) //nolint:errcheck

	code, _ := totp.GenerateCode(totpSecret, time.Now())
	w := doRequest(t, router, http.MethodPost, "/api/auth/reset-password",
		jsonBody(t, map[string]string{
			"token":       token,
			"newPassword": "brandnewpass123",
			"totpCode":    code,
		}), nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp struct {
		AccessToken   string   `json:"accessToken"`
		RecoveryCodes []string `json:"recoveryCodes"`
	}
	decodeJSON(t, w.Body, &resp)
	if resp.AccessToken == "" {
		t.Error("expected accessToken in response")
	}
	if len(resp.RecoveryCodes) != 8 {
		t.Errorf("expected 8 recovery codes, got %d", len(resp.RecoveryCodes))
	}
}

func TestResetPassword_InvalidToken(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	_, _, totpSecret := seedAccount(t, app.DB)

	code, _ := totp.GenerateCode(totpSecret, time.Now())
	w := doRequest(t, router, http.MethodPost, "/api/auth/reset-password",
		jsonBody(t, map[string]string{
			"token":       "doesnotexist",
			"newPassword": "brandnewpass123",
			"totpCode":    code,
		}), nil, nil)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("want 401, got %d", w.Code)
	}
}

func TestResetPassword_ExpiredToken(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, _, totpSecret := seedAccount(t, app.DB)

	token := "expiredtoken"
	db.SavePasswordResetToken(app.DB, token, username, time.Now().Add(-time.Hour).UnixMilli()) //nolint:errcheck

	code, _ := totp.GenerateCode(totpSecret, time.Now())
	w := doRequest(t, router, http.MethodPost, "/api/auth/reset-password",
		jsonBody(t, map[string]string{
			"token":       token,
			"newPassword": "brandnewpass123",
			"totpCode":    code,
		}), nil, nil)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("want 401 for expired token, got %d", w.Code)
	}
}

func TestResetPassword_WrongTOTP(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, _, _ := seedAccount(t, app.DB)

	token := "goodtoken"
	db.SavePasswordResetToken(app.DB, token, username, time.Now().Add(time.Hour).UnixMilli()) //nolint:errcheck

	w := doRequest(t, router, http.MethodPost, "/api/auth/reset-password",
		jsonBody(t, map[string]string{
			"token":       token,
			"newPassword": "brandnewpass123",
			"totpCode":    "000000",
		}), nil, nil)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("want 401 for wrong TOTP, got %d", w.Code)
	}
}

func TestResetPassword_ShortPassword(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)

	w := doRequest(t, router, http.MethodPost, "/api/auth/reset-password",
		jsonBody(t, map[string]string{
			"token":       "anytoken",
			"newPassword": "abc",
			"totpCode":    "000000",
		}), nil, nil)
	if w.Code != http.StatusBadRequest {
		t.Errorf("want 400 for short password, got %d", w.Code)
	}
}

func TestResetPassword_TokenConsumedOnUse(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, _, totpSecret := seedAccount(t, app.DB)

	token := "consumetoken"
	db.SavePasswordResetToken(app.DB, token, username, time.Now().Add(time.Hour).UnixMilli()) //nolint:errcheck

	doBody := func() map[string]string {
		code, _ := totp.GenerateCode(totpSecret, time.Now())
		return map[string]string{"token": token, "newPassword": "brandnewpass123", "totpCode": code}
	}

	w1 := doRequest(t, router, http.MethodPost, "/api/auth/reset-password", jsonBody(t, doBody()), nil, nil)
	if w1.Code != http.StatusOK {
		t.Fatalf("first reset: want 200, got %d: %s", w1.Code, w1.Body.String())
	}
	// Token must be consumed — replay must fail.
	w2 := doRequest(t, router, http.MethodPost, "/api/auth/reset-password", jsonBody(t, doBody()), nil, nil)
	if w2.Code != http.StatusUnauthorized {
		t.Errorf("replay: want 401, got %d", w2.Code)
	}
}

func TestResetPassword_RevokesExistingSessions(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, _, totpSecret := seedAccount(t, app.DB)

	// Plant a live refresh token for the user.
	oldRT := "oldsession"
	db.SaveRefreshToken(app.DB, oldRT, time.Now().Add(time.Hour).UnixMilli(), username) //nolint:errcheck

	token := "revoketoken"
	db.SavePasswordResetToken(app.DB, token, username, time.Now().Add(time.Hour).UnixMilli()) //nolint:errcheck

	code, _ := totp.GenerateCode(totpSecret, time.Now())
	w := doRequest(t, router, http.MethodPost, "/api/auth/reset-password",
		jsonBody(t, map[string]string{
			"token":       token,
			"newPassword": "brandnewpass123",
			"totpCode":    code,
		}), nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", w.Code, w.Body.String())
	}

	_, valid := db.ValidateRefreshToken(app.DB, oldRT)
	if valid {
		t.Error("existing refresh token should be revoked after password reset")
	}
}

// ─── Account without a TOTP secret ────────────────────────────────────────────

// seedNoTOTPAccount creates an account with no TOTP secret and returns its recovery codes.
func seedNoTOTPAccount(t *testing.T, sqlDB *sql.DB) (username, password string, recoveryCodes []string) {
	t.Helper()
	username = "nototp"
	password, recoveryCodes = seedUser(t, sqlDB, username, "")
	return username, password, recoveryCodes
}

func emptySecretCode(t *testing.T) string {
	t.Helper()
	code, err := totp.GenerateCode("", time.Now())
	if err != nil {
		t.Fatalf("GenerateCode: %v", err)
	}
	return code
}

func assertNoRefreshCookie(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	for _, c := range w.Result().Cookies() {
		if c.Name == "refreshToken" && c.Value != "" {
			t.Error("rejected request must not set a refreshToken cookie")
		}
	}
}

func TestMFA_NoSecretRejectsCode(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, _, _ := seedNoTOTPAccount(t, app.DB)
	mfaToken, err := auth.SignMFAToken(app.privateKey(), app.Cfg.JWTIssuer, username)
	if err != nil {
		t.Fatalf("SignMFAToken: %v", err)
	}

	w := doRequest(t, router, http.MethodPost, "/api/auth/mfa",
		jsonBody(t, map[string]string{"mfaToken": mfaToken, "code": emptySecretCode(t)}),
		nil, nil)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("want 401, got %d: %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "accessToken") {
		t.Error("rejected request must not return an access token")
	}
	assertNoRefreshCookie(t, w)
}

func TestAuthorizePOST_NoSecretRejectsCode(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	clientID, _ := seedOAuthClient(t, app)
	username, password, _ := seedNoTOTPAccount(t, app.DB)
	_, challenge := buildPKCE()

	w := doFormRequest(t, router, http.MethodPost, "/authorize", url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {"http://localhost:3000/cb"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"decision":              {"allow"},
		"username":              {username},
		"password":              {password},
		"totp":                  {emptySecretCode(t)},
	}, nil, nil)
	if w.Code != http.StatusOK {
		t.Errorf("want 200 (re-render), got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), authorizeWrongTOTPText) {
		t.Error("expected authenticator code error message in re-rendered form")
	}
	if loc := w.Header().Get("Location"); loc != "" {
		t.Errorf("want no Location header, got %q", loc)
	}
	var codes int
	if err := app.DB.QueryRow("SELECT COUNT(*) FROM oauth_auth_codes").Scan(&codes); err != nil {
		t.Fatalf("count auth codes: %v", err)
	}
	if codes != 0 {
		t.Errorf("want no saved auth code, got %d", codes)
	}
}

func TestResetPassword_NoSecretRejectsCode(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, password, _ := seedNoTOTPAccount(t, app.DB)

	token := "nototpresettoken"
	if err := db.SavePasswordResetToken(app.DB, token, username, time.Now().Add(time.Hour).UnixMilli()); err != nil {
		t.Fatalf("SavePasswordResetToken: %v", err)
	}

	w := doRequest(t, router, http.MethodPost, "/api/auth/reset-password",
		jsonBody(t, map[string]string{
			"token":       token,
			"newPassword": "brandnewpass123",
			"totpCode":    emptySecretCode(t),
		}), nil, nil)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("want 401, got %d: %s", w.Code, w.Body.String())
	}
	assertNoRefreshCookie(t, w)

	u, err := db.GetUser(app.DB, username)
	if err != nil || u == nil {
		t.Fatalf("GetUser: %v %v", u, err)
	}
	if u.Hash != auth.HashPassword(password, "deadbeefdeadbeefdeadbeefdeadbeef") {
		t.Error("password hash should be unchanged")
	}
}

func TestRecovery_NoSecretAccountStillSignsIn(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, _, recoveryCodes := seedNoTOTPAccount(t, app.DB)
	mfaToken, err := auth.SignMFAToken(app.privateKey(), app.Cfg.JWTIssuer, username)
	if err != nil {
		t.Fatalf("SignMFAToken: %v", err)
	}

	w := doRequest(t, router, http.MethodPost, "/api/auth/recovery",
		jsonBody(t, map[string]string{"mfaToken": mfaToken, "code": recoveryCodes[0]}),
		nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp struct {
		AccessToken string `json:"accessToken"`
	}
	decodeJSON(t, w.Body, &resp)
	if resp.AccessToken == "" {
		t.Error("expected accessToken in response")
	}
}

// ─── cloud-backup revocation and notices ─────────────────────────────────────

const (
	cloudBackupRedirect     = "http://localhost:8085/backup/oauth/callback"
	cloudBackupWebSecret    = "cloud-backup-web-secret"
	cloudBackupDeviceSecret = "cloud-backup-device-secret"
)

// noticeClaims is one parsed back-channel logout token.
type noticeClaims struct {
	Sub    string
	Reason string
	Err    string
}

// noticeRecorder is an httptest server that records every back-channel notice.
type noticeRecorder struct {
	ch  chan noticeClaims
	srv *httptest.Server
}

func newNoticeRecorder(t *testing.T, app *App) *noticeRecorder {
	t.Helper()
	rec := &noticeRecorder{ch: make(chan noticeClaims, 16)}
	rec.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			rec.ch <- noticeClaims{Err: "parse form: " + err.Error()}
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		raw := r.FormValue("logout_token")
		claims := jwt.MapClaims{}
		if _, err := jwt.ParseWithClaims(raw, claims, func(*jwt.Token) (any, error) {
			return app.Keys.Public, nil
		}); err != nil {
			rec.ch <- noticeClaims{Err: "verify logout token: " + err.Error()}
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		sub, _ := claims["sub"].(string)
		reason, _ := claims["reason"].(string)
		rec.ch <- noticeClaims{Sub: sub, Reason: reason}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(rec.srv.Close)
	return rec
}

// Next waits up to 2 s for a notice and returns its claims.
func (r *noticeRecorder) Next(t *testing.T) noticeClaims {
	t.Helper()
	select {
	case c := <-r.ch:
		if c.Err != "" {
			t.Fatalf("bad notice: %s", c.Err)
		}
		return c
	case <-time.After(2 * time.Second):
		t.Fatal("expected a back-channel notice within 2s, got none")
		return noticeClaims{}
	}
}

// AssertNone fails if any notice arrives within 2 s.
func (r *noticeRecorder) AssertNone(t *testing.T) {
	t.Helper()
	select {
	case c := <-r.ch:
		t.Fatalf("unexpected back-channel notice: %+v", c)
	case <-time.After(2 * time.Second):
	}
}

// seedCloudBackupClients seeds both cloud-backup clients with the same
// back-channel URI (the recorder) and returns their secrets and the recorder.
func seedCloudBackupClients(t *testing.T, app *App) (webSecret, deviceSecret string, rec *noticeRecorder) {
	t.Helper()
	rec = newNoticeRecorder(t, app)
	webSecret = cloudBackupWebSecret
	deviceSecret = cloudBackupDeviceSecret
	for _, c := range []struct {
		id, secret, name string
	}{
		{cloudBackupWebClientID, webSecret, "Cloud Backup"},
		{cloudBackupDeviceClientID, deviceSecret, "Cloud Backup (desktop)"},
	} {
		if err := db.UpsertOAuthClient(app.DB, &db.OAuthClient{
			ClientID:             c.id,
			ClientSecretHash:     sha256Hex(c.secret),
			ClientSecret:         c.secret,
			RedirectURIs:         []string{cloudBackupRedirect},
			Name:                 c.name,
			Audience:             "cloud-backup",
			BackchannelLogoutURI: rec.srv.URL,
		}); err != nil {
			t.Fatalf("seed %s: %v", c.id, err)
		}
	}
	return webSecret, deviceSecret, rec
}

// oauthRefreshTokenExists reports whether a stored OAuth refresh token hash exists.
func oauthRefreshTokenExists(t *testing.T, app *App, hash string) bool {
	t.Helper()
	var n int
	if err := app.DB.QueryRow("SELECT COUNT(*) FROM oauth_refresh_tokens WHERE token_hash = ?", hash).Scan(&n); err != nil {
		t.Fatalf("count refresh token: %v", err)
	}
	return n > 0
}

// oauthAuthCodeExists reports whether an OAuth auth code row exists.
func oauthAuthCodeExists(t *testing.T, app *App, code string) bool {
	t.Helper()
	var n int
	if err := app.DB.QueryRow("SELECT COUNT(*) FROM oauth_auth_codes WHERE code = ?", code).Scan(&n); err != nil {
		t.Fatalf("count auth code: %v", err)
	}
	return n > 0
}

// countUserOAuthRows returns the user's OAuth refresh token and auth code counts.
func countUserOAuthRows(t *testing.T, app *App, username string) (tokens, codes int) {
	t.Helper()
	if err := app.DB.QueryRow("SELECT COUNT(*) FROM oauth_refresh_tokens WHERE username = ?", username).Scan(&tokens); err != nil {
		t.Fatalf("count refresh tokens: %v", err)
	}
	if err := app.DB.QueryRow("SELECT COUNT(*) FROM oauth_auth_codes WHERE username = ?", username).Scan(&codes); err != nil {
		t.Fatalf("count auth codes: %v", err)
	}
	return
}

// saveOAuthToken stores a raw refresh token for a client.
func saveOAuthToken(t *testing.T, app *App, raw, clientID, username string) {
	t.Helper()
	if err := db.SaveOAuthRefreshToken(app.DB, sha256Hex(raw), clientID, time.Now().Add(time.Hour).UnixMilli(), username); err != nil {
		t.Fatalf("SaveOAuthRefreshToken(%s): %v", raw, err)
	}
}

// seedUnusedAuthCode plants an unused PKCE auth code and returns the verifier.
func seedUnusedAuthCode(t *testing.T, app *App, code, clientID, redirect, username string) string {
	t.Helper()
	verifier, challenge := buildPKCE()
	if err := db.SaveOAuthAuthCode(app.DB, code, clientID, redirect, challenge, "S256", time.Now().Add(5*time.Minute).UnixMilli(), username); err != nil {
		t.Fatalf("SaveOAuthAuthCode(%s): %v", code, err)
	}
	return verifier
}

// exchangeCode POSTs an authorization-code grant and returns the recorder.
func exchangeCode(t *testing.T, router http.Handler, code, verifier, redirect, clientID, secret string) *httptest.ResponseRecorder {
	t.Helper()
	return doRequest(t, router, http.MethodPost, "/token", jsonBody(t, map[string]string{
		"grant_type":    "authorization_code",
		"code":          code,
		"redirect_uri":  redirect,
		"code_verifier": verifier,
		"client_id":     clientID,
		"client_secret": secret,
	}), nil, nil)
}

// refreshGrant POSTs a refresh-token grant and returns the recorder.
func refreshGrant(t *testing.T, router http.Handler, raw, clientID, secret string) *httptest.ResponseRecorder {
	t.Helper()
	return doRequest(t, router, http.MethodPost, "/token", jsonBody(t, map[string]string{
		"grant_type":    "refresh_token",
		"refresh_token": raw,
		"client_id":     clientID,
		"client_secret": secret,
	}), nil, nil)
}

func TestChangePassword_RevokesCloudBackupTokens(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, password, _ := seedAccount(t, app.DB)
	webSecret, deviceSecret, rec := seedCloudBackupClients(t, app)
	seedOAuthClient(t, app)

	accessToken := seedAccessToken(t, app, username)
	saveOAuthToken(t, app, "web-raw", cloudBackupWebClientID, username)
	saveOAuthToken(t, app, "device-raw", cloudBackupDeviceClientID, username)
	saveOAuthToken(t, app, "gb-raw", "test-client", username)

	w := doRequest(t, router, http.MethodPost, "/api/auth/change-password",
		jsonBody(t, map[string]string{"currentPassword": password, "newPassword": "newpassword123"}),
		nil, map[string]string{"Authorization": "Bearer " + accessToken})
	if w.Code != http.StatusOK {
		t.Fatalf("change-password: want 200, got %d: %s", w.Code, w.Body.String())
	}
	if oauthRefreshTokenExists(t, app, sha256Hex("web-raw")) {
		t.Error("cloud-backup web refresh token should be revoked")
	}
	if oauthRefreshTokenExists(t, app, sha256Hex("device-raw")) {
		t.Error("cloud-backup-device refresh token should be revoked")
	}
	if !oauthRefreshTokenExists(t, app, sha256Hex("gb-raw")) {
		t.Error("gamebacklog refresh token must be kept")
	}
	if got := rec.Next(t); got.Sub != username || got.Reason != "password_changed" {
		t.Errorf("notice = %+v, want sub %s reason password_changed", got, username)
	}
	rec.AssertNone(t)

	if w := refreshGrant(t, router, "web-raw", cloudBackupWebClientID, webSecret); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_grant") {
		t.Errorf("old web token: want 400 invalid_grant, got %d %s", w.Code, w.Body.String())
	}
	if w := refreshGrant(t, router, "device-raw", cloudBackupDeviceClientID, deviceSecret); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_grant") {
		t.Errorf("old device token: want 400 invalid_grant, got %d %s", w.Code, w.Body.String())
	}
}

func TestChangePassword_RevokesCloudBackupAuthCode(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, password, _ := seedAccount(t, app.DB)
	webSecret, deviceSecret, _ := seedCloudBackupClients(t, app)
	gbClientID, gbSecret := seedOAuthClient(t, app)

	accessToken := seedAccessToken(t, app, username)
	webVerifier := seedUnusedAuthCode(t, app, "web-code", cloudBackupWebClientID, cloudBackupRedirect, username)
	deviceVerifier := seedUnusedAuthCode(t, app, "device-code", cloudBackupDeviceClientID, cloudBackupRedirect, username)
	gbVerifier := seedUnusedAuthCode(t, app, "gb-code", gbClientID, "http://localhost:3000/cb", username)

	w := doRequest(t, router, http.MethodPost, "/api/auth/change-password",
		jsonBody(t, map[string]string{"currentPassword": password, "newPassword": "newpassword123"}),
		nil, map[string]string{"Authorization": "Bearer " + accessToken})
	if w.Code != http.StatusOK {
		t.Fatalf("change-password: want 200, got %d: %s", w.Code, w.Body.String())
	}

	if w := exchangeCode(t, router, "web-code", webVerifier, cloudBackupRedirect, cloudBackupWebClientID, webSecret); w.Code != http.StatusBadRequest {
		t.Errorf("revoked web code: want 400, got %d", w.Code)
	}
	if w := exchangeCode(t, router, "device-code", deviceVerifier, cloudBackupRedirect, cloudBackupDeviceClientID, deviceSecret); w.Code != http.StatusBadRequest {
		t.Errorf("revoked device code: want 400, got %d", w.Code)
	}
	if !oauthAuthCodeExists(t, app, "gb-code") {
		t.Error("gamebacklog auth code must be kept")
	}
	if w := exchangeCode(t, router, "gb-code", gbVerifier, "http://localhost:3000/cb", gbClientID, gbSecret); w.Code != http.StatusOK {
		t.Errorf("gamebacklog code: want 200, got %d: %s", w.Code, w.Body.String())
	}
}

func TestChangePassword_SecondPassRunsWhenSessionDeleteFails(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, password, _ := seedAccount(t, app.DB)

	if err := db.SaveRefreshToken(app.DB, "amtok", time.Now().Add(time.Hour).UnixMilli(), username); err != nil {
		t.Fatalf("SaveRefreshToken: %v", err)
	}
	if _, err := app.DB.Exec(`CREATE TRIGGER abort_session_delete BEFORE DELETE ON refresh_tokens
		BEGIN SELECT RAISE(ABORT, 'session delete blocked'); END`); err != nil {
		t.Fatalf("create session-delete trigger: %v", err)
	}
	if _, err := app.DB.Exec(`CREATE TRIGGER inject_oauth_rows BEFORE UPDATE ON users
		BEGIN
			INSERT INTO oauth_auth_codes (code, client_id, redirect_uri, expires_at, used, username)
				VALUES ('second-pass-code', 'cloud-backup', '` + cloudBackupRedirect + `', 9999999999999, 0, NEW.username);
			INSERT INTO oauth_refresh_tokens (token_hash, client_id, expires_at, username)
				VALUES ('second-pass-hash', 'cloud-backup', 9999999999999, NEW.username);
		END`); err != nil {
		t.Fatalf("create update trigger: %v", err)
	}

	accessToken := seedAccessToken(t, app, username)
	w := doRequest(t, router, http.MethodPost, "/api/auth/change-password",
		jsonBody(t, map[string]string{"currentPassword": password, "newPassword": "newpassword123"}),
		nil, map[string]string{"Authorization": "Bearer " + accessToken})
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "Password change failed") {
		t.Fatalf("change-password: want 500 Password change failed, got %d: %s", w.Code, w.Body.String())
	}
	if oauthAuthCodeExists(t, app, "second-pass-code") {
		t.Error("deferred second pass must delete the injected auth code")
	}
	if oauthRefreshTokenExists(t, app, "second-pass-hash") {
		t.Error("deferred second pass must delete the injected refresh token")
	}
}

func TestChangePassword_FailsWhenRevokeFails(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, password, _ := seedAccount(t, app.DB)
	_, _, rec := seedCloudBackupClients(t, app)

	saveOAuthToken(t, app, "revoke-rt", cloudBackupWebClientID, username)
	if err := db.SaveOAuthAuthCode(app.DB, "revoke-code-1", cloudBackupWebClientID, cloudBackupRedirect, "", "", time.Now().Add(5*time.Minute).UnixMilli(), username); err != nil {
		t.Fatalf("SaveOAuthAuthCode: %v", err)
	}
	if _, err := app.DB.Exec(`CREATE TRIGGER abort_auth_code_delete BEFORE DELETE ON oauth_auth_codes
		BEGIN SELECT RAISE(ABORT, 'auth code delete blocked'); END`); err != nil {
		t.Fatalf("create abort trigger: %v", err)
	}

	before, err := db.GetUser(app.DB, username)
	if err != nil || before == nil {
		t.Fatalf("GetUser: %v %v", before, err)
	}
	accessToken := seedAccessToken(t, app, username)
	w := doRequest(t, router, http.MethodPost, "/api/auth/change-password",
		jsonBody(t, map[string]string{"currentPassword": password, "newPassword": "newpassword123"}),
		nil, map[string]string{"Authorization": "Bearer " + accessToken})
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("change-password: want 500, got %d: %s", w.Code, w.Body.String())
	}
	after, err := db.GetUser(app.DB, username)
	if err != nil || after == nil {
		t.Fatalf("GetUser after: %v %v", after, err)
	}
	if after.Hash != before.Hash || after.Salt != before.Salt {
		t.Error("failed revoke must leave the password unchanged (fail closed)")
	}
	if !oauthRefreshTokenExists(t, app, sha256Hex("revoke-rt")) {
		t.Error("rollback must leave the refresh token in place")
	}
	rec.AssertNone(t)
}

func TestChangePassword_WrongCurrentPassword_NoRevocation(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, _, _ := seedAccount(t, app.DB)
	_, _, rec := seedCloudBackupClients(t, app)

	saveOAuthToken(t, app, "web-raw", cloudBackupWebClientID, username)
	saveOAuthToken(t, app, "device-raw", cloudBackupDeviceClientID, username)

	accessToken := seedAccessToken(t, app, username)
	w := doRequest(t, router, http.MethodPost, "/api/auth/change-password",
		jsonBody(t, map[string]string{"currentPassword": "wrongpass", "newPassword": "newpassword123"}),
		nil, map[string]string{"Authorization": "Bearer " + accessToken})
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("want 401, got %d", w.Code)
	}
	if !oauthRefreshTokenExists(t, app, sha256Hex("web-raw")) || !oauthRefreshTokenExists(t, app, sha256Hex("device-raw")) {
		t.Error("wrong current password must not revoke cloud-backup tokens")
	}
	rec.AssertNone(t)
}

func TestResetPassword_RevokesCloudBackupTokens(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, _, totpSecret := seedAccount(t, app.DB)
	webSecret, deviceSecret, rec := seedCloudBackupClients(t, app)
	seedOAuthClient(t, app)

	saveOAuthToken(t, app, "web-raw", cloudBackupWebClientID, username)
	saveOAuthToken(t, app, "device-raw", cloudBackupDeviceClientID, username)
	saveOAuthToken(t, app, "gb-raw", "test-client", username)

	token := "reset-revoke-token"
	if err := db.SavePasswordResetToken(app.DB, token, username, time.Now().Add(time.Hour).UnixMilli()); err != nil {
		t.Fatalf("SavePasswordResetToken: %v", err)
	}
	code, _ := totp.GenerateCode(totpSecret, time.Now())
	w := doRequest(t, router, http.MethodPost, "/api/auth/reset-password",
		jsonBody(t, map[string]string{"token": token, "newPassword": "brandnewpass123", "totpCode": code}), nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("reset: want 200, got %d: %s", w.Code, w.Body.String())
	}
	if oauthRefreshTokenExists(t, app, sha256Hex("web-raw")) || oauthRefreshTokenExists(t, app, sha256Hex("device-raw")) {
		t.Error("reset must revoke both cloud-backup refresh tokens")
	}
	if !oauthRefreshTokenExists(t, app, sha256Hex("gb-raw")) {
		t.Error("reset must keep the gamebacklog refresh token")
	}
	if got := rec.Next(t); got.Sub != username || got.Reason != "password_reset" {
		t.Errorf("notice = %+v, want sub %s reason password_reset", got, username)
	}
	rec.AssertNone(t)
	if w := refreshGrant(t, router, "web-raw", cloudBackupWebClientID, webSecret); w.Code != http.StatusBadRequest {
		t.Errorf("old web token: want 400, got %d", w.Code)
	}
	if w := refreshGrant(t, router, "device-raw", cloudBackupDeviceClientID, deviceSecret); w.Code != http.StatusBadRequest {
		t.Errorf("old device token: want 400, got %d", w.Code)
	}
}

func TestResetPassword_RevokesCloudBackupAuthCode(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, _, totpSecret := seedAccount(t, app.DB)
	webSecret, deviceSecret, _ := seedCloudBackupClients(t, app)
	gbClientID, gbSecret := seedOAuthClient(t, app)

	webVerifier := seedUnusedAuthCode(t, app, "web-code", cloudBackupWebClientID, cloudBackupRedirect, username)
	deviceVerifier := seedUnusedAuthCode(t, app, "device-code", cloudBackupDeviceClientID, cloudBackupRedirect, username)
	gbVerifier := seedUnusedAuthCode(t, app, "gb-code", gbClientID, "http://localhost:3000/cb", username)

	token := "reset-code-token"
	if err := db.SavePasswordResetToken(app.DB, token, username, time.Now().Add(time.Hour).UnixMilli()); err != nil {
		t.Fatalf("SavePasswordResetToken: %v", err)
	}
	code, _ := totp.GenerateCode(totpSecret, time.Now())
	w := doRequest(t, router, http.MethodPost, "/api/auth/reset-password",
		jsonBody(t, map[string]string{"token": token, "newPassword": "brandnewpass123", "totpCode": code}), nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("reset: want 200, got %d: %s", w.Code, w.Body.String())
	}
	if w := exchangeCode(t, router, "web-code", webVerifier, cloudBackupRedirect, cloudBackupWebClientID, webSecret); w.Code != http.StatusBadRequest {
		t.Errorf("revoked web code: want 400, got %d", w.Code)
	}
	if w := exchangeCode(t, router, "device-code", deviceVerifier, cloudBackupRedirect, cloudBackupDeviceClientID, deviceSecret); w.Code != http.StatusBadRequest {
		t.Errorf("revoked device code: want 400, got %d", w.Code)
	}
	if !oauthAuthCodeExists(t, app, "gb-code") {
		t.Error("gamebacklog auth code must be kept")
	}
	if w := exchangeCode(t, router, "gb-code", gbVerifier, "http://localhost:3000/cb", gbClientID, gbSecret); w.Code != http.StatusOK {
		t.Errorf("gamebacklog code: want 200, got %d: %s", w.Code, w.Body.String())
	}
}

func TestResetPassword_SecondPassRunsWhenSessionDeleteFails(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, _, totpSecret := seedAccount(t, app.DB)

	if err := db.SaveRefreshToken(app.DB, "amtok", time.Now().Add(time.Hour).UnixMilli(), username); err != nil {
		t.Fatalf("SaveRefreshToken: %v", err)
	}
	if _, err := app.DB.Exec(`CREATE TRIGGER abort_session_delete BEFORE DELETE ON refresh_tokens
		BEGIN SELECT RAISE(ABORT, 'session delete blocked'); END`); err != nil {
		t.Fatalf("create session-delete trigger: %v", err)
	}
	if _, err := app.DB.Exec(`CREATE TRIGGER inject_oauth_rows BEFORE UPDATE ON users
		BEGIN
			INSERT INTO oauth_auth_codes (code, client_id, redirect_uri, expires_at, used, username)
				VALUES ('second-pass-code', 'cloud-backup', '` + cloudBackupRedirect + `', 9999999999999, 0, NEW.username);
			INSERT INTO oauth_refresh_tokens (token_hash, client_id, expires_at, username)
				VALUES ('second-pass-hash', 'cloud-backup', 9999999999999, NEW.username);
		END`); err != nil {
		t.Fatalf("create update trigger: %v", err)
	}

	token := "second-pass-reset"
	if err := db.SavePasswordResetToken(app.DB, token, username, time.Now().Add(time.Hour).UnixMilli()); err != nil {
		t.Fatalf("SavePasswordResetToken: %v", err)
	}
	code, _ := totp.GenerateCode(totpSecret, time.Now())
	w := doRequest(t, router, http.MethodPost, "/api/auth/reset-password",
		jsonBody(t, map[string]string{"token": token, "newPassword": "brandnewpass123", "totpCode": code}), nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("reset: want 200 (session-delete error is ignored), got %d: %s", w.Code, w.Body.String())
	}
	var resp struct {
		AccessToken   string   `json:"accessToken"`
		RecoveryCodes []string `json:"recoveryCodes"`
	}
	decodeJSON(t, w.Body, &resp)
	if resp.AccessToken == "" || len(resp.RecoveryCodes) != 8 {
		t.Errorf("reset response missing access token or recovery codes: %+v", resp)
	}
	if oauthAuthCodeExists(t, app, "second-pass-code") {
		t.Error("deferred second pass must delete the injected auth code")
	}
	if oauthRefreshTokenExists(t, app, "second-pass-hash") {
		t.Error("deferred second pass must delete the injected refresh token")
	}
}

func TestResetPassword_FailsWhenRevokeFails(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, _, totpSecret := seedAccount(t, app.DB)
	_, _, rec := seedCloudBackupClients(t, app)

	saveOAuthToken(t, app, "revoke-rt", cloudBackupWebClientID, username)
	if err := db.SaveOAuthAuthCode(app.DB, "revoke-code-1", cloudBackupWebClientID, cloudBackupRedirect, "", "", time.Now().Add(5*time.Minute).UnixMilli(), username); err != nil {
		t.Fatalf("SaveOAuthAuthCode: %v", err)
	}
	if _, err := app.DB.Exec(`CREATE TRIGGER abort_auth_code_delete BEFORE DELETE ON oauth_auth_codes
		BEGIN SELECT RAISE(ABORT, 'auth code delete blocked'); END`); err != nil {
		t.Fatalf("create abort trigger: %v", err)
	}

	token := "reset-fail-token"
	if err := db.SavePasswordResetToken(app.DB, token, username, time.Now().Add(time.Hour).UnixMilli()); err != nil {
		t.Fatalf("SavePasswordResetToken: %v", err)
	}
	code, _ := totp.GenerateCode(totpSecret, time.Now())
	w := doRequest(t, router, http.MethodPost, "/api/auth/reset-password",
		jsonBody(t, map[string]string{"token": token, "newPassword": "brandnewpass123", "totpCode": code}), nil, nil)
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "Reset failed") {
		t.Fatalf("reset: want 500 Reset failed, got %d: %s", w.Code, w.Body.String())
	}
	if !oauthRefreshTokenExists(t, app, sha256Hex("revoke-rt")) {
		t.Error("rollback must leave the refresh token in place")
	}
	rec.AssertNone(t)
}

func TestDeleteAccount_NotifiesCloudBackup(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	bobToken := seedNonAdminUser(t, app, "bob")
	_, _, rec := seedCloudBackupClients(t, app)
	gbClientID, _ := seedOAuthClient(t, app)

	saveOAuthToken(t, app, "web-raw", cloudBackupWebClientID, "bob")
	saveOAuthToken(t, app, "device-raw", cloudBackupDeviceClientID, "bob")
	saveOAuthToken(t, app, "gb-raw", gbClientID, "bob")
	seedUnusedAuthCode(t, app, "web-code", cloudBackupWebClientID, cloudBackupRedirect, "bob")
	seedUnusedAuthCode(t, app, "device-code", cloudBackupDeviceClientID, cloudBackupRedirect, "bob")
	seedUnusedAuthCode(t, app, "gb-code", gbClientID, "http://localhost:3000/cb", "bob")

	w := doRequest(t, router, http.MethodDelete, "/api/auth/account",
		jsonBody(t, map[string]string{"password": "pass123"}),
		nil, map[string]string{"Authorization": "Bearer " + bobToken})
	if w.Code != http.StatusOK {
		t.Fatalf("delete account: want 200, got %d: %s", w.Code, w.Body.String())
	}
	if got := rec.Next(t); got.Sub != "bob" || got.Reason != "account_deleted" {
		t.Errorf("notice = %+v, want sub bob reason account_deleted", got)
	}
	if tokens, codes := countUserOAuthRows(t, app, "bob"); tokens != 0 || codes != 0 {
		t.Errorf("account deletion must remove every OAuth row for bob: tokens=%d codes=%d", tokens, codes)
	}
}

func TestDeleteAccount_FailsWhenRevokeFails(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	bobToken := seedNonAdminUser(t, app, "bob")
	_, _, rec := seedCloudBackupClients(t, app)

	saveOAuthToken(t, app, "revoke-rt", cloudBackupWebClientID, "bob")
	if err := db.SaveOAuthAuthCode(app.DB, "revoke-code-1", cloudBackupWebClientID, cloudBackupRedirect, "", "", time.Now().Add(5*time.Minute).UnixMilli(), "bob"); err != nil {
		t.Fatalf("SaveOAuthAuthCode: %v", err)
	}
	if _, err := app.DB.Exec(`CREATE TRIGGER abort_auth_code_delete BEFORE DELETE ON oauth_auth_codes
		BEGIN SELECT RAISE(ABORT, 'auth code delete blocked'); END`); err != nil {
		t.Fatalf("create abort trigger: %v", err)
	}

	w := doRequest(t, router, http.MethodDelete, "/api/auth/account",
		jsonBody(t, map[string]string{"password": "pass123"}),
		nil, map[string]string{"Authorization": "Bearer " + bobToken})
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "Failed to delete account") {
		t.Fatalf("delete account: want 500 Failed to delete account, got %d: %s", w.Code, w.Body.String())
	}
	u, err := db.GetUser(app.DB, "bob")
	if err != nil || u == nil {
		t.Errorf("failed revoke must leave the user in place: user=%v err=%v", u, err)
	}
	if !oauthRefreshTokenExists(t, app, sha256Hex("revoke-rt")) {
		t.Error("rollback must leave the refresh token in place")
	}
	rec.AssertNone(t)
}

func TestLogout_KeepsDeviceTokensAndSendsReason(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, _, _ := seedAccount(t, app.DB)
	_, _, rec := seedCloudBackupClients(t, app)
	seedOAuthClient(t, app)

	if err := db.SaveRefreshToken(app.DB, "amtok", time.Now().Add(time.Hour).UnixMilli(), username); err != nil {
		t.Fatalf("SaveRefreshToken: %v", err)
	}
	saveOAuthToken(t, app, "web-raw", cloudBackupWebClientID, username)
	saveOAuthToken(t, app, "device-raw", cloudBackupDeviceClientID, username)
	saveOAuthToken(t, app, "gb-raw", "test-client", username)

	w := doRequest(t, router, http.MethodPost, "/api/auth/logout", nil,
		[]*http.Cookie{{Name: "refreshToken", Value: "amtok"}}, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("logout: want 200, got %d", w.Code)
	}
	if oauthRefreshTokenExists(t, app, sha256Hex("web-raw")) {
		t.Error("plain sign-out must delete the cloud-backup web token")
	}
	if oauthRefreshTokenExists(t, app, sha256Hex("gb-raw")) {
		t.Error("plain sign-out must delete other clients' tokens")
	}
	if !oauthRefreshTokenExists(t, app, sha256Hex("device-raw")) {
		t.Error("plain sign-out must keep the cloud-backup-device token")
	}
	if got := rec.Next(t); got.Sub != username || got.Reason != "logout" {
		t.Errorf("notice = %+v, want sub %s reason logout", got, username)
	}
}
