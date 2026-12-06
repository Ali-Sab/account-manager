package handler

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"account-manager/internal/auth"
	"account-manager/internal/db"
)

// seedNonAdminUser creates a second user with IsAdmin=false and returns their access token.
func seedNonAdminUser(t *testing.T, app *App, username string) string {
	t.Helper()
	salt := "aabbccddeeff00112233445566778899"
	hash := auth.HashPassword("pass123", salt)
	secret, err := auth.GenerateSecret()
	if err != nil {
		t.Fatalf("GenerateSecret: %v", err)
	}
	_, hashes, err := auth.GenerateRecoveryCodes(salt, 8)
	if err != nil {
		t.Fatalf("GenerateRecoveryCodes: %v", err)
	}
	if err := db.CreateUser(app.DB, &db.User{
		Username:      username,
		Hash:          hash,
		Salt:          salt,
		TotpSecret:    secret,
		RecoveryCodes: hashes,
		IsAdmin:       false,
		CreatedAt:     time.Now().UnixMilli(),
	}); err != nil {
		t.Fatalf("CreateUser(%s): %v", username, err)
	}
	return seedAccessToken(t, app, username)
}

// ─── AdminOnly middleware ─────────────────────────────────────────────────────

func TestAdminOnly_NonAdminForbidden(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	seedAccount(t, app.DB) // alice (admin)
	bobToken := seedNonAdminUser(t, app, "bob")

	w := doRequest(t, router, http.MethodGet, "/api/admin/users",
		nil, nil, map[string]string{"Authorization": "Bearer " + bobToken})
	if w.Code != http.StatusForbidden {
		t.Errorf("want 403 for non-admin, got %d", w.Code)
	}
}

func TestAdminOnly_UnauthenticatedRejected(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)

	w := doRequest(t, router, http.MethodGet, "/api/admin/users", nil, nil, nil)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("want 401 without token, got %d", w.Code)
	}
}

// ─── AdminListUsers ───────────────────────────────────────────────────────────

func TestAdminListUsers_HappyPath(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, _, _ := seedAccount(t, app.DB)
	accessToken := seedAccessToken(t, app, username)
	seedNonAdminUser(t, app, "bob")

	w := doRequest(t, router, http.MethodGet, "/api/admin/users",
		nil, nil, map[string]string{"Authorization": "Bearer " + accessToken})
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp []struct {
		Username string `json:"username"`
		IsAdmin  bool   `json:"isAdmin"`
	}
	decodeJSON(t, w.Body, &resp)
	if len(resp) != 2 {
		t.Fatalf("expected 2 users, got %d", len(resp))
	}
	found := map[string]bool{}
	for _, u := range resp {
		found[u.Username] = true
	}
	if !found["alice"] || !found["bob"] {
		t.Errorf("expected alice and bob in list, got %v", resp)
	}
}

func TestAdminListUsers_NonAdmin(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	seedAccount(t, app.DB)
	bobToken := seedNonAdminUser(t, app, "bob")

	w := doRequest(t, router, http.MethodGet, "/api/admin/users",
		nil, nil, map[string]string{"Authorization": "Bearer " + bobToken})
	if w.Code != http.StatusForbidden {
		t.Errorf("want 403, got %d", w.Code)
	}
}

// ─── AdminDeleteUser ──────────────────────────────────────────────────────────

func TestAdminDeleteUser_HappyPath(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, _, _ := seedAccount(t, app.DB)
	accessToken := seedAccessToken(t, app, username)
	seedNonAdminUser(t, app, "bob")

	w := doRequest(t, router, http.MethodDelete, "/api/admin/users/bob",
		nil, nil, map[string]string{"Authorization": "Bearer " + accessToken})
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", w.Code, w.Body.String())
	}
	// Bob should be gone.
	u, _ := db.GetUser(app.DB, "bob")
	if u != nil {
		t.Error("expected bob to be deleted from DB")
	}
}

func TestAdminDeleteUser_SelfDeleteForbidden(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, _, _ := seedAccount(t, app.DB)
	accessToken := seedAccessToken(t, app, username)

	w := doRequest(t, router, http.MethodDelete, "/api/admin/users/alice",
		nil, nil, map[string]string{"Authorization": "Bearer " + accessToken})
	if w.Code != http.StatusBadRequest {
		t.Errorf("want 400 for self-delete, got %d", w.Code)
	}
}

func TestAdminDeleteUser_RevokesRefreshTokens(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, _, _ := seedAccount(t, app.DB)
	accessToken := seedAccessToken(t, app, username)
	seedNonAdminUser(t, app, "bob")

	// Plant a refresh token for bob.
	bobRT := "bobrefreshtoken"
	db.SaveRefreshToken(app.DB, bobRT, time.Now().Add(time.Hour).UnixMilli(), "bob") //nolint:errcheck

	doRequest(t, router, http.MethodDelete, "/api/admin/users/bob",
		nil, nil, map[string]string{"Authorization": "Bearer " + accessToken})

	_, valid := db.ValidateRefreshToken(app.DB, bobRT)
	if valid {
		t.Error("bob's refresh token should be revoked after deletion")
	}
}

func TestAdminDeleteUser_NonAdmin(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	seedAccount(t, app.DB) // alice (admin, target)
	bobToken := seedNonAdminUser(t, app, "bob")

	w := doRequest(t, router, http.MethodDelete, "/api/admin/users/alice",
		nil, nil, map[string]string{"Authorization": "Bearer " + bobToken})
	if w.Code != http.StatusForbidden {
		t.Errorf("want 403 for non-admin delete, got %d", w.Code)
	}
}

// ─── AdminCreateInvite ────────────────────────────────────────────────────────

func TestAdminCreateInvite_HappyPath(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, _, _ := seedAccount(t, app.DB)
	accessToken := seedAccessToken(t, app, username)

	w := doRequest(t, router, http.MethodPost, "/api/admin/invite",
		nil, nil, map[string]string{"Authorization": "Bearer " + accessToken})
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp struct {
		Token string `json:"token"`
		URL   string `json:"url"`
	}
	decodeJSON(t, w.Body, &resp)
	if resp.Token == "" {
		t.Error("expected non-empty invite token")
	}
	if resp.URL == "" {
		t.Error("expected non-empty invite URL")
	}
	// Verify token is stored in DB.
	invite, err := db.GetPendingInvite(app.DB, resp.Token)
	if err != nil || invite == nil {
		t.Errorf("invite token not found in DB: %v", err)
	}
	if invite.InvitedBy != username {
		t.Errorf("expected invitedBy=%s, got %s", username, invite.InvitedBy)
	}
}

func TestAdminCreateInvite_NonAdmin(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	seedAccount(t, app.DB)
	bobToken := seedNonAdminUser(t, app, "bob")

	w := doRequest(t, router, http.MethodPost, "/api/admin/invite",
		nil, nil, map[string]string{"Authorization": "Bearer " + bobToken})
	if w.Code != http.StatusForbidden {
		t.Errorf("want 403 for non-admin, got %d", w.Code)
	}
}

// ─── AdminDeleteUser: cloud-backup revocation ────────────────────────────────

func TestAdminDeleteUser_NotifiesCloudBackup(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, _, _ := seedAccount(t, app.DB)
	accessToken := seedAccessToken(t, app, username)
	seedNonAdminUser(t, app, "bob")
	_, _, rec := seedCloudBackupClients(t, app)
	gbClientID, _ := seedOAuthClient(t, app)

	saveOAuthToken(t, app, "web-raw", cloudBackupWebClientID, "bob")
	saveOAuthToken(t, app, "device-raw", cloudBackupDeviceClientID, "bob")
	saveOAuthToken(t, app, "gb-raw", gbClientID, "bob")
	seedUnusedAuthCode(t, app, "web-code", cloudBackupWebClientID, cloudBackupRedirect, "bob")
	seedUnusedAuthCode(t, app, "device-code", cloudBackupDeviceClientID, cloudBackupRedirect, "bob")
	seedUnusedAuthCode(t, app, "gb-code", gbClientID, "http://localhost:3000/cb", "bob")

	w := doRequest(t, router, http.MethodDelete, "/api/admin/users/bob",
		nil, nil, map[string]string{"Authorization": "Bearer " + accessToken})
	if w.Code != http.StatusOK {
		t.Fatalf("admin delete: want 200, got %d: %s", w.Code, w.Body.String())
	}
	if got := rec.Next(t); got.Sub != "bob" || got.Reason != "account_deleted" {
		t.Errorf("notice = %+v, want sub bob reason account_deleted", got)
	}
	if tokens, codes := countUserOAuthRows(t, app, "bob"); tokens != 0 || codes != 0 {
		t.Errorf("admin deletion must remove every OAuth row for bob: tokens=%d codes=%d", tokens, codes)
	}
}

func TestAdminDeleteUser_FailsWhenRevokeFails(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, _, _ := seedAccount(t, app.DB)
	accessToken := seedAccessToken(t, app, username)
	seedNonAdminUser(t, app, "bob")
	_, _, rec := seedCloudBackupClients(t, app)

	saveOAuthToken(t, app, "revoke-rt", cloudBackupWebClientID, "bob")
	if err := db.SaveOAuthAuthCode(app.DB, "revoke-code-1", cloudBackupWebClientID, cloudBackupRedirect, "", "", time.Now().Add(5*time.Minute).UnixMilli(), "bob"); err != nil {
		t.Fatalf("SaveOAuthAuthCode: %v", err)
	}
	if _, err := app.DB.Exec(`CREATE TRIGGER abort_auth_code_delete BEFORE DELETE ON oauth_auth_codes
		BEGIN SELECT RAISE(ABORT, 'auth code delete blocked'); END`); err != nil {
		t.Fatalf("create abort trigger: %v", err)
	}

	w := doRequest(t, router, http.MethodDelete, "/api/admin/users/bob",
		nil, nil, map[string]string{"Authorization": "Bearer " + accessToken})
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "Failed to delete user") {
		t.Fatalf("admin delete: want 500 Failed to delete user, got %d: %s", w.Code, w.Body.String())
	}
	u, err := db.GetUser(app.DB, "bob")
	if err != nil || u == nil {
		t.Errorf("failed revoke must leave the target in place: user=%v err=%v", u, err)
	}
	if !oauthRefreshTokenExists(t, app, sha256Hex("revoke-rt")) {
		t.Error("rollback must leave the refresh token in place")
	}
	rec.AssertNone(t)
}
