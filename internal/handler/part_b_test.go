package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"account-manager/internal/db"
)

func TestOAuthClientInfo(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	clientID, _ := seedOAuthClient(t, app)

	w := doRequest(t, router, http.MethodGet,
		"/api/oauth/client?client_id="+clientID+"&redirect_uri="+url.QueryEscape("http://localhost:3000/cb"),
		nil, nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", w.Code, w.Body.String())
	}
	if cc := w.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}
	var resp map[string]string
	decodeJSON(t, w.Body, &resp)
	if resp["clientId"] != clientID || resp["name"] != "Test App" || resp["redirectUri"] != "http://localhost:3000/cb" {
		t.Errorf("unexpected response: %v", resp)
	}
	for _, secret := range []string{"clientSecret", "audience", "redirectUris"} {
		if _, ok := resp[secret]; ok {
			t.Errorf("response must not include %s", secret)
		}
	}

	cases := []struct {
		name string
		path string
		code int
		err  string
	}{
		{"missing params", "/api/oauth/client?client_id=" + clientID, http.StatusBadRequest, "invalid_request"},
		{"unknown client", "/api/oauth/client?client_id=nope&redirect_uri=" + url.QueryEscape("http://localhost:3000/cb"), http.StatusNotFound, "unknown_client"},
		{"bad redirect", "/api/oauth/client?client_id=" + clientID + "&redirect_uri=" + url.QueryEscape("http://evil/cb"), http.StatusBadRequest, "invalid_redirect_uri"},
	}
	for _, tc := range cases {
		w := doRequest(t, router, http.MethodGet, tc.path, nil, nil, nil)
		if w.Code != tc.code {
			t.Errorf("%s: want %d, got %d", tc.name, tc.code, w.Code)
		}
		var body map[string]string
		decodeJSON(t, w.Body, &body)
		if body["error"] != tc.err {
			t.Errorf("%s: error = %q, want %q", tc.name, body["error"], tc.err)
		}
	}
}

func TestOAuthClientInfo_NameFallsBackToClientID(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	if err := db.UpsertOAuthClient(app.DB, &db.OAuthClient{
		ClientID: "no-name", ClientSecretHash: strings.Repeat("a", 64),
		RedirectURIs: []string{"http://localhost:3000/cb"}, Name: "", Audience: "x",
	}); err != nil {
		t.Fatalf("UpsertOAuthClient: %v", err)
	}
	w := doRequest(t, router, http.MethodGet,
		"/api/oauth/client?client_id=no-name&redirect_uri="+url.QueryEscape("http://localhost:3000/cb"),
		nil, nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d", w.Code)
	}
	var resp map[string]string
	decodeJSON(t, w.Body, &resp)
	if resp["name"] != "no-name" {
		t.Errorf("name = %q, want no-name", resp["name"])
	}
}

func seedSecondClient(t *testing.T, app *App, id, name, redirect string) {
	t.Helper()
	if err := db.UpsertOAuthClient(app.DB, &db.OAuthClient{
		ClientID: id, ClientSecretHash: strings.Repeat("b", 64),
		RedirectURIs: []string{redirect}, Name: name, Audience: id,
	}); err != nil {
		t.Fatalf("UpsertOAuthClient(%s): %v", id, err)
	}
}

func TestAccountApps_List(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	seedOAuthClient(t, app)
	seedSecondClient(t, app, "second", "Second App", "https://x.example/cb")
	seedAccount(t, app.DB)
	token := seedAccessToken(t, app, "alice")

	old := time.Now().Add(-72 * time.Hour).UnixMilli()
	recent := time.Now().Add(-time.Hour).UnixMilli()
	if err := db.UpsertOAuthGrant(app.DB, "alice", "test-client", true, old); err != nil {
		t.Fatalf("grant: %v", err)
	}
	if err := db.UpsertOAuthGrant(app.DB, "alice", "second", false, recent); err != nil {
		t.Fatalf("grant: %v", err)
	}
	// Clear last_used_at on the older grant to model an app never refreshed.
	if _, err := app.DB.Exec("UPDATE oauth_grants SET last_used_at = NULL WHERE username='alice' AND client_id='test-client'"); err != nil {
		t.Fatalf("clear last_used: %v", err)
	}
	// A different user's grant must not appear.
	if err := db.UpsertOAuthGrant(app.DB, "bob", "test-client", true, recent); err != nil {
		t.Fatalf("bob grant: %v", err)
	}

	w := doRequest(t, router, http.MethodGet, "/api/account/apps", nil, nil,
		map[string]string{"Authorization": "Bearer " + token})
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp struct {
		Apps []struct {
			ClientID    string  `json:"clientId"`
			Name        string  `json:"name"`
			RedirectURI string  `json:"redirectUri"`
			GrantedAt   string  `json:"grantedAt"`
			LastUsedAt  *string `json:"lastUsedAt"`
			Remember    bool    `json:"remember"`
		} `json:"apps"`
	}
	decodeJSON(t, w.Body, &resp)
	if len(resp.Apps) != 2 {
		t.Fatalf("apps = %d, want 2: %+v", len(resp.Apps), resp.Apps)
	}
	// Sorted by COALESCE(last_used_at, granted_at) DESC: second (recent) first.
	if resp.Apps[0].ClientID != "second" {
		t.Errorf("first app = %s, want second", resp.Apps[0].ClientID)
	}
	if resp.Apps[0].Name != "Second App" || resp.Apps[0].RedirectURI != "https://x.example/cb" || resp.Apps[0].Remember {
		t.Errorf("unexpected second app: %+v", resp.Apps[0])
	}
	if resp.Apps[0].LastUsedAt == nil {
		t.Error("second app lastUsedAt should be set")
	}
	second := resp.Apps[1]
	if second.ClientID != "test-client" || second.Name != "Test App" || second.RedirectURI != "http://localhost:3000/cb" || !second.Remember {
		t.Errorf("unexpected first app: %+v", second)
	}
	if second.LastUsedAt != nil {
		t.Errorf("test-client lastUsedAt = %v, want null", *second.LastUsedAt)
	}
	if _, err := time.Parse(time.RFC3339, second.GrantedAt); err != nil {
		t.Errorf("grantedAt %q is not RFC3339: %v", second.GrantedAt, err)
	}
}

func TestAccountApps_EmptyListIsArray(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	seedAccount(t, app.DB)
	token := seedAccessToken(t, app, "alice")
	w := doRequest(t, router, http.MethodGet, "/api/account/apps", nil, nil,
		map[string]string{"Authorization": "Bearer " + token})
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), `"apps":[]`) {
		t.Errorf("empty list should be []: %s", w.Body.String())
	}
}

func TestAccountApps_RevokeDeletesGrantTokensAndCodes(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	clientID, _ := seedOAuthClient(t, app)
	seedSecondClient(t, app, "keep", "Keep App", "https://k.example/cb")
	seedAccount(t, app.DB)
	token := seedAccessToken(t, app, "alice")
	now := time.Now().UnixMilli()
	_ = db.UpsertOAuthGrant(app.DB, "alice", clientID, true, now)
	_ = db.UpsertOAuthGrant(app.DB, "alice", "keep", true, now)
	_ = db.UpsertOAuthGrant(app.DB, "bob", clientID, true, now)
	_ = db.SaveOAuthRefreshToken(app.DB, "rh1", clientID, time.Now().Add(time.Hour).UnixMilli(), "alice")
	_ = db.SaveOAuthRefreshToken(app.DB, "rh2", "keep", time.Now().Add(time.Hour).UnixMilli(), "alice")
	_ = db.SaveOAuthRefreshToken(app.DB, "rh3", clientID, time.Now().Add(time.Hour).UnixMilli(), "bob")
	_ = db.SaveOAuthAuthCode(app.DB, "code-unused", clientID, "http://localhost:3000/cb", "ch", "S256", time.Now().Add(time.Minute).UnixMilli(), "alice")
	_ = db.SaveOAuthAuthCode(app.DB, "code-keep", "keep", "https://k.example/cb", "ch", "S256", time.Now().Add(time.Minute).UnixMilli(), "alice")

	w := doRequest(t, router, http.MethodDelete, "/api/account/apps/"+clientID, nil, nil,
		map[string]string{"Authorization": "Bearer " + token})
	if w.Code != http.StatusOK {
		t.Fatalf("revoke: want 200, got %d: %s", w.Code, w.Body.String())
	}
	if g, _ := db.GetOAuthGrant(app.DB, "alice", clientID); g != nil {
		t.Error("alice grant should be deleted")
	}
	if g, _ := db.GetOAuthGrant(app.DB, "alice", "keep"); g == nil {
		t.Error("other client grant must remain")
	}
	if g, _ := db.GetOAuthGrant(app.DB, "bob", clientID); g == nil {
		t.Error("other user grant must remain")
	}
	var n int
	_ = app.DB.QueryRow("SELECT COUNT(*) FROM oauth_refresh_tokens WHERE username='alice' AND client_id=?", clientID).Scan(&n)
	if n != 0 {
		t.Errorf("alice refresh tokens for client = %d, want 0", n)
	}
	_ = app.DB.QueryRow("SELECT COUNT(*) FROM oauth_refresh_tokens WHERE username='alice' AND client_id='keep'").Scan(&n)
	if n != 1 {
		t.Errorf("keep refresh tokens = %d, want 1", n)
	}
	_ = app.DB.QueryRow("SELECT COUNT(*) FROM oauth_refresh_tokens WHERE username='bob' AND client_id=?", clientID).Scan(&n)
	if n != 1 {
		t.Errorf("bob refresh tokens = %d, want 1", n)
	}
	_ = app.DB.QueryRow("SELECT COUNT(*) FROM oauth_auth_codes WHERE username='alice' AND client_id=? AND used=0", clientID).Scan(&n)
	if n != 0 {
		t.Errorf("alice unconsumed codes = %d, want 0", n)
	}
	_ = app.DB.QueryRow("SELECT COUNT(*) FROM oauth_auth_codes WHERE code='code-keep'").Scan(&n)
	if n != 1 {
		t.Errorf("other client code = %d, want 1", n)
	}

	// Idempotent second call.
	w2 := doRequest(t, router, http.MethodDelete, "/api/account/apps/"+clientID, nil, nil,
		map[string]string{"Authorization": "Bearer " + token})
	if w2.Code != http.StatusOK {
		t.Errorf("second revoke: want 200, got %d", w2.Code)
	}
}

func TestLogoutGET_AuthorizeTargetRedirects(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	seedAccount(t, app.DB)
	_ = db.SaveRefreshToken(app.DB, "sessiontok", time.Now().Add(time.Hour).UnixMilli(), "alice")

	target := "http://localhost:3001/accounts/authorize?client_id=test-client&redirect_uri=" + url.QueryEscape("http://localhost:3000/cb") + "&response_type=code&code_challenge=abc&code_challenge_method=S256"
	w := doRequest(t, router, http.MethodGet, "/logout?post_logout_redirect_uri="+url.QueryEscape(target), nil,
		[]*http.Cookie{{Name: "refreshToken", Value: "sessiontok"}}, nil)
	if w.Code != http.StatusFound {
		t.Fatalf("want 302, got %d: %s", w.Code, w.Body.String())
	}
	if loc := w.Header().Get("Location"); loc != target {
		t.Errorf("Location = %q, want %q", loc, target)
	}
	var cleared bool
	for _, c := range w.Result().Cookies() {
		if c.Name == "refreshToken" && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Error("refreshToken cookie should be cleared")
	}
	if _, ok := db.ValidateRefreshToken(app.DB, "sessiontok"); ok {
		t.Error("session token should be revoked")
	}
}

func TestLogoutGET_AuthorizeTargetRejectsInvalid(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	cases := map[string]string{
		"wrong path":     "http://localhost:3001/accounts/authorize/x?client_id=a&redirect_uri=b",
		"other host":     "https://evil.example/accounts/authorize?client_id=a&redirect_uri=b",
		"missing client": "http://localhost:3001/accounts/authorize?redirect_uri=b",
		"missing redir":  "http://localhost:3001/accounts/authorize?client_id=a",
		"foreign port":   "http://localhost:9999/accounts/authorize?client_id=a&redirect_uri=b",
	}
	for name, target := range cases {
		w := doRequest(t, router, http.MethodGet, "/logout?post_logout_redirect_uri="+url.QueryEscape(target), nil, nil, nil)
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: want 400, got %d", name, w.Code)
		}
	}
}

func TestLogoutGET_RegisteredOriginStillShowsPage(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	seedOAuthClient(t, app)
	target := "http://localhost:3000/after-logout"
	w := doRequest(t, router, http.MethodGet, "/logout?post_logout_redirect_uri="+url.QueryEscape(target), nil, nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("want 200 page, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "You&#39;ve been signed out") && !strings.Contains(w.Body.String(), "You've been signed out") {
		t.Error("expected logout confirmation page")
	}
}

func TestWebAuthnRenameCredential(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	seedAccount(t, app.DB)
	token := seedAccessToken(t, app, "alice")
	cred := db.PasskeyCredential{
		CredentialID: "cred1", Username: "alice", PublicKey: "pk", DeviceName: "Old",
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if err := db.WritePasskeyCredential(app.DB, &cred); err != nil {
		t.Fatalf("WritePasskeyCredential: %v", err)
	}
	other := db.PasskeyCredential{
		CredentialID: "credbob", Username: "bob", PublicKey: "pk", DeviceName: "Bob's",
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if err := db.WritePasskeyCredential(app.DB, &other); err != nil {
		t.Fatalf("WritePasskeyCredential(bob): %v", err)
	}
	headers := map[string]string{"Authorization": "Bearer " + token}

	w := doRequest(t, router, http.MethodPatch, "/api/webauthn/credentials/cred1",
		jsonBody(t, map[string]string{"name": "  Alison’s iPad  "}), nil, headers)
	if w.Code != http.StatusOK {
		t.Fatalf("rename: want 200, got %d: %s", w.Code, w.Body.String())
	}
	pks, _ := db.ReadPasskeyCredentialsByUser(app.DB, "alice")
	if len(pks) != 1 || pks[0].DeviceName != "Alison’s iPad" {
		t.Errorf("stored name = %+v", pks)
	}

	// Empty name.
	w = doRequest(t, router, http.MethodPatch, "/api/webauthn/credentials/cred1",
		jsonBody(t, map[string]string{"name": "   "}), nil, headers)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "Enter a name for this passkey.") {
		t.Errorf("empty name: %d %s", w.Code, w.Body.String())
	}
	// Too long (41 runes).
	long := strings.Repeat("é", 41)
	w = doRequest(t, router, http.MethodPatch, "/api/webauthn/credentials/cred1",
		jsonBody(t, map[string]string{"name": long}), nil, headers)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "That name is too long. Use 40 characters or fewer.") {
		t.Errorf("long name: %d %s", w.Code, w.Body.String())
	}
	// 40 runes is accepted.
	w = doRequest(t, router, http.MethodPatch, "/api/webauthn/credentials/cred1",
		jsonBody(t, map[string]string{"name": strings.Repeat("é", 40)}), nil, headers)
	if w.Code != http.StatusOK {
		t.Errorf("40 runes: want 200, got %d: %s", w.Code, w.Body.String())
	}
	// Other user's row -> 404 and unchanged.
	w = doRequest(t, router, http.MethodPatch, "/api/webauthn/credentials/credbob",
		jsonBody(t, map[string]string{"name": "Hijack"}), nil, headers)
	if w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "Passkey not found") {
		t.Errorf("other row: %d %s", w.Code, w.Body.String())
	}
	bobPks, _ := db.ReadPasskeyCredentialsByUser(app.DB, "bob")
	if len(bobPks) != 1 || bobPks[0].DeviceName != "Bob's" {
		t.Errorf("bob's row changed: %+v", bobPks)
	}
	// Missing row.
	w = doRequest(t, router, http.MethodPatch, "/api/webauthn/credentials/nope",
		jsonBody(t, map[string]string{"name": "X"}), nil, headers)
	if w.Code != http.StatusNotFound {
		t.Errorf("missing row: want 404, got %d", w.Code)
	}
}

func TestWebAuthnAddDeviceFinish_RejectsLongName(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	seedAccount(t, app.DB)
	token := seedAccessToken(t, app, "alice")
	_ = db.WriteWebAuthnSession(app.DB, "add_device:alice:nonce1", "challenge")
	cookies := []*http.Cookie{{Name: "refreshToken", Value: "x"}, {Name: "wa_add_nonce", Value: "nonce1"}}
	w := doRequest(t, router, http.MethodPost, "/api/webauthn/add-device/finish",
		jsonBody(t, map[string]string{"name": strings.Repeat("a", 41)}), cookies,
		map[string]string{"Authorization": "Bearer " + token})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("want 400, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "That name is too long. Use 40 characters or fewer.") {
		t.Errorf("body = %s", w.Body.String())
	}
	var count int
	_ = app.DB.QueryRow("SELECT COUNT(*) FROM passkey_credentials").Scan(&count)
	if count != 0 {
		t.Errorf("no passkey should be created, got %d", count)
	}
}

func TestPasskeyDeviceName(t *testing.T) {
	if got := passkeyDeviceName("  My phone  ", 0); got != "My phone" {
		t.Errorf("named = %q", got)
	}
	if got := passkeyDeviceName("", 0); got != "Device 1" {
		t.Errorf("default 1 = %q", got)
	}
	if got := passkeyDeviceName("   ", 2); got != "Device 3" {
		t.Errorf("default 3 = %q", got)
	}
}

func TestExtractOptionalName(t *testing.T) {
	req, _ := http.NewRequest(http.MethodPost, "/", strings.NewReader(`{"id":"abc","name":"  Phone  ","response":{}}`))
	name, err := extractOptionalName(req)
	if err != nil || name != "Phone" {
		t.Fatalf("name=%q err=%v", name, err)
	}
	var rest map[string]any
	if err := json.NewDecoder(req.Body).Decode(&rest); err != nil {
		t.Fatalf("decode rest: %v", err)
	}
	if _, ok := rest["name"]; ok {
		t.Error("name should be removed from the credential body")
	}
	if rest["id"] != "abc" {
		t.Errorf("rest = %v", rest)
	}
}

func TestOAuthAccessTokenTTL15Minutes(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	seedAccount(t, app.DB)

	for _, tc := range []struct {
		name     string
		audience string
	}{
		{"normal", "gamebacklog"},
		{"mcp", "mcp"},
	} {
		clientID := "client-" + tc.name
		secret := "secret-" + tc.name
		if err := db.UpsertOAuthClient(app.DB, &db.OAuthClient{
			ClientID: clientID, ClientSecretHash: sha256Hex(secret),
			RedirectURIs: []string{"http://localhost:3000/cb"}, Name: tc.name, Audience: tc.audience,
		}); err != nil {
			t.Fatalf("UpsertOAuthClient: %v", err)
		}
		verifier, challenge := buildPKCE()
		code := "code-" + tc.name
		_ = db.SaveOAuthAuthCode(app.DB, code, clientID, "http://localhost:3000/cb", challenge, "S256", time.Now().Add(5*time.Minute).UnixMilli(), "alice")
		w := doRequest(t, router, http.MethodPost, "/token", jsonBody(t, map[string]string{
			"grant_type": "authorization_code", "code": code,
			"redirect_uri": "http://localhost:3000/cb", "code_verifier": verifier,
			"client_id": clientID, "client_secret": secret,
		}), nil, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("%s token: %d %s", tc.name, w.Code, w.Body.String())
		}
		var resp struct {
			AccessToken string `json:"access_token"`
			ExpiresIn   int    `json:"expires_in"`
		}
		decodeJSON(t, w.Body, &resp)
		if resp.ExpiresIn != 900 {
			t.Errorf("%s expires_in = %d, want 900", tc.name, resp.ExpiresIn)
		}
		claims := accessClaims(t, resp.AccessToken)
		ttl := claims.ExpiresAt.Time.Sub(claims.IssuedAt.Time)
		if ttl != 15*time.Minute {
			t.Errorf("%s token TTL = %v, want 15m", tc.name, ttl)
		}
	}
}

func TestBrowserAccessTokenTTL15Minutes(t *testing.T) {
	app := newTestApp(t)
	seedAccount(t, app.DB)
	req := httptest.NewRequest(http.MethodPost, "/api/auth/mfa", nil)
	w := httptest.NewRecorder()
	accessToken, _, err := app.issueSession(w, req, "alice")
	if err != nil {
		t.Fatalf("issueSession: %v", err)
	}
	claims := accessClaims(t, accessToken)
	if ttl := claims.ExpiresAt.Time.Sub(claims.IssuedAt.Time); ttl != 15*time.Minute {
		t.Errorf("browser access token TTL = %v, want 15m", ttl)
	}
}
