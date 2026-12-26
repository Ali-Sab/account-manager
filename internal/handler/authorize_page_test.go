package handler

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"account-manager/internal/db"
)

func authorizeTestChallenge() string {
	h := sha256.Sum256([]byte("testverifier12345678901234567890123456789012345"))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func authorizeQuery(clientID, redirectURI string) string {
	return "client_id=" + clientID +
		"&redirect_uri=" + url.QueryEscape(redirectURI) +
		"&response_type=code" +
		"&code_challenge=" + authorizeTestChallenge() +
		"&code_challenge_method=S256" +
		"&state=st"
}

func TestAuthorizeGET_NoSession_RedirectsToSPAHandoff(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	clientID, _ := seedOAuthClient(t, app)
	query := authorizeQuery(clientID, "http://localhost:3000/cb")

	w := doRequest(t, router, http.MethodGet, "/authorize?"+query, nil, nil, nil)
	if w.Code != http.StatusFound {
		t.Fatalf("want 302, got %d", w.Code)
	}
	loc := w.Header().Get("Location")
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatalf("parse Location: %v", err)
	}
	if u.Scheme+"://"+u.Host+u.Path != "http://localhost:3001/accounts/" {
		t.Errorf("handoff location = %q", loc)
	}
	if u.Query().Get("expired") != "" {
		t.Errorf("plain handoff must not be expired: %q", loc)
	}
	if got, want := u.Query().Get("return_to"), "http://localhost:3001/authorize?"+query; got != want {
		t.Errorf("return_to = %q, want %q", got, want)
	}
}

func TestAuthorizeGET_DenyDecision_RedirectsAccessDenied(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	clientID, _ := seedOAuthClient(t, app)
	query := authorizeQuery(clientID, "http://localhost:3000/cb") + "&decision=deny"

	w := doRequest(t, router, http.MethodGet, "/authorize?"+query, nil, nil, nil)
	if w.Code != http.StatusFound {
		t.Fatalf("want 302, got %d", w.Code)
	}
	loc := w.Header().Get("Location")
	if !strings.HasPrefix(loc, "http://localhost:3000/cb?error=access_denied") {
		t.Errorf("deny redirect = %q", loc)
	}
	if !strings.Contains(loc, "state=st") {
		t.Errorf("deny redirect lost state: %q", loc)
	}
}

func TestAuthorizeGET_SignedIn_RendersConsentPage(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	clientID, _ := seedOAuthClient(t, app)
	username, _, _ := seedAccount(t, app.DB)
	db.SaveRefreshToken(app.DB, "validcookie", time.Now().Add(time.Hour).UnixMilli(), username) //nolint:errcheck
	query := authorizeQuery(clientID, "http://localhost:3000/cb")

	w := doRequest(t, router, http.MethodGet, "/authorize?"+query, nil,
		[]*http.Cookie{{Name: "refreshToken", Value: "validcookie"}}, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("want 200 consent page, got %d", w.Code)
	}
	if cc := w.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("want Cache-Control no-store, got %q", cc)
	}
	body := w.Body.String()
	for _, want := range []string{
		"Authorize Test App",
		"Test App wants to use your homelab account. Check what it gets, then choose whether to allow it.",
		"This request",
		"<dt>Client</dt>",
		"<dt>Returns to</dt>",
		"http://localhost:3000/cb",
		"<dt>Shares</dt>",
		"Your username and whether you’re an admin",
		"<dt>Never sees</dt>",
		"Your password, email or passkeys",
		`aria-label="Allow or deny Test App"`,
		"Allow Test App?",
		"Signed in as <strong>" + username + "</strong>",
		`class="badge solid">Admin</span>`,
		"Not you? Use a different account",
		`/logout?post_logout_redirect_uri=`,
		`name="remember" value="1" checked`,
		"Remember this app",
		"You won’t see this screen again for Test App. You can revoke it in Connected apps.",
		`name="decision" value="allow"`,
		`name="decision" value="deny"`,
		">Allow<",
		">Deny<",
		"Deny returns you to Test App without access. You stay signed in here.",
		`id="rememberApp"`,
		`aria-describedby="remember-hint"`,
		`id="themeBtn"`,
		`aria-controls="theme-panel"`,
		"prefers-color-scheme",
		`localStorage.getItem("theme")`,
		`@font-face`,
		`data:font/woff2;base64,`,
		`href="/"`,
		"Homelab home",
		"Skip to main content",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("consent page missing %q", want)
		}
	}
	for _, unwanted := range []string{
		"fonts.googleapis",
		"fonts.gstatic",
		`url("/accounts/fonts/`,
		`name="password"`,
		`name="totp"`,
		`name="username"`,
		"Sign in &amp; allow",
	} {
		if strings.Contains(body, unwanted) {
			t.Errorf("consent page must not contain %q", unwanted)
		}
	}
}

func TestAuthorizeGET_SignedInNonAdmin_NoBadge(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	clientID, _ := seedOAuthClient(t, app)
	username, _, _ := seedAccount(t, app.DB)
	if _, err := app.DB.Exec("UPDATE users SET is_admin = 0 WHERE username = ?", username); err != nil {
		t.Fatalf("clear admin: %v", err)
	}
	db.SaveRefreshToken(app.DB, "validcookie", time.Now().Add(time.Hour).UnixMilli(), username) //nolint:errcheck
	query := authorizeQuery(clientID, "http://localhost:3000/cb")

	w := doRequest(t, router, http.MethodGet, "/authorize?"+query, nil,
		[]*http.Cookie{{Name: "refreshToken", Value: "validcookie"}}, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d", w.Code)
	}
	body := w.Body.String()
	if strings.Contains(body, `class="badge solid"`) {
		t.Error("non-admin consent page must not show the Admin badge")
	}
	if !strings.Contains(body, "Signed in as <strong>"+username+"</strong>") {
		t.Error("non-admin consent page must still show the username")
	}
}

func TestAuthorizeGET_RememberedGrant_AutoIssuesCode(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	clientID, _ := seedOAuthClient(t, app)
	username, _, _ := seedAccount(t, app.DB)
	db.SaveRefreshToken(app.DB, "validcookie", time.Now().Add(time.Hour).UnixMilli(), username) //nolint:errcheck
	if err := db.UpsertOAuthGrant(app.DB, username, clientID, true, time.Now().Add(-time.Hour).UnixMilli()); err != nil {
		t.Fatalf("UpsertOAuthGrant: %v", err)
	}
	query := authorizeQuery(clientID, "http://localhost:3000/cb")

	w := doRequest(t, router, http.MethodGet, "/authorize?"+query, nil,
		[]*http.Cookie{{Name: "refreshToken", Value: "validcookie"}}, nil)
	if w.Code != http.StatusFound {
		t.Fatalf("want 302, got %d: %s", w.Code, w.Body.String())
	}
	if loc := w.Header().Get("Location"); !strings.Contains(loc, "code=") {
		t.Errorf("expected code in redirect, got %q", loc)
	}
	g, err := db.GetOAuthGrant(app.DB, username, clientID)
	if err != nil || g == nil {
		t.Fatalf("grant missing: %v", err)
	}
	if g.LastUsedAt == nil || *g.LastUsedAt <= time.Now().Add(-time.Minute).UnixMilli() {
		t.Errorf("last_used_at not updated: %v", g.LastUsedAt)
	}
}

func TestAuthorizeGET_UnrememberedGrant_ShowsUncheckedConsent(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	clientID, _ := seedOAuthClient(t, app)
	username, _, _ := seedAccount(t, app.DB)
	db.SaveRefreshToken(app.DB, "validcookie", time.Now().Add(time.Hour).UnixMilli(), username) //nolint:errcheck
	if err := db.UpsertOAuthGrant(app.DB, username, clientID, false, time.Now().UnixMilli()); err != nil {
		t.Fatalf("UpsertOAuthGrant: %v", err)
	}
	query := authorizeQuery(clientID, "http://localhost:3000/cb")

	w := doRequest(t, router, http.MethodGet, "/authorize?"+query, nil,
		[]*http.Cookie{{Name: "refreshToken", Value: "validcookie"}}, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d", w.Code)
	}
	body := w.Body.String()
	if strings.Contains(body, `name="remember" value="1" checked`) {
		t.Error("remember must be unchecked when the grant has remember=0")
	}
	if !strings.Contains(body, "You’ll be asked again next time Test App asks for your account.") {
		t.Error("unchecked hint copy missing")
	}
}

func TestAuthorizePOST_AllowWithSession_CreatesGrantAndRedirects(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	clientID, _ := seedOAuthClient(t, app)
	username, _, _ := seedAccount(t, app.DB)
	db.SaveRefreshToken(app.DB, "validcookie", time.Now().Add(time.Hour).UnixMilli(), username) //nolint:errcheck

	w := doFormRequest(t, router, http.MethodPost, "/authorize", url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {"http://localhost:3000/cb"},
		"response_type":         {"code"},
		"code_challenge":        {authorizeTestChallenge()},
		"code_challenge_method": {"S256"},
		"state":                 {"mystate"},
		"decision":              {"allow"},
		"remember":              {"1"},
	}, []*http.Cookie{{Name: "refreshToken", Value: "validcookie"}}, nil)
	if w.Code != http.StatusFound {
		t.Fatalf("want 302, got %d: %s", w.Code, w.Body.String())
	}
	loc := w.Header().Get("Location")
	if !strings.Contains(loc, "code=") || !strings.Contains(loc, "state=mystate") {
		t.Errorf("redirect = %q", loc)
	}
	g, err := db.GetOAuthGrant(app.DB, username, clientID)
	if err != nil || g == nil {
		t.Fatalf("grant missing: %v", err)
	}
	if !g.Remember {
		t.Error("grant should be remembered")
	}
	var codes int
	if err := app.DB.QueryRow("SELECT COUNT(*) FROM oauth_auth_codes").Scan(&codes); err != nil {
		t.Fatalf("count codes: %v", err)
	}
	if codes != 1 {
		t.Errorf("auth codes = %d, want 1", codes)
	}
}

func TestAuthorizePOST_AllowUnchecked_UpdatesRememberZeroAndKeepsGrantedAt(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	clientID, _ := seedOAuthClient(t, app)
	username, _, _ := seedAccount(t, app.DB)
	db.SaveRefreshToken(app.DB, "validcookie", time.Now().Add(time.Hour).UnixMilli(), username) //nolint:errcheck
	grantedAt := time.Now().Add(-48 * time.Hour).UnixMilli()
	if err := db.UpsertOAuthGrant(app.DB, username, clientID, true, grantedAt); err != nil {
		t.Fatalf("UpsertOAuthGrant: %v", err)
	}

	w := doFormRequest(t, router, http.MethodPost, "/authorize", url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {"http://localhost:3000/cb"},
		"response_type":         {"code"},
		"code_challenge":        {authorizeTestChallenge()},
		"code_challenge_method": {"S256"},
		"decision":              {"allow"},
	}, []*http.Cookie{{Name: "refreshToken", Value: "validcookie"}}, nil)
	if w.Code != http.StatusFound {
		t.Fatalf("want 302, got %d: %s", w.Code, w.Body.String())
	}
	g, _ := db.GetOAuthGrant(app.DB, username, clientID)
	if g == nil {
		t.Fatal("grant row must remain")
	}
	if g.Remember {
		t.Error("grant should now have remember=0")
	}
	if g.GrantedAt != grantedAt {
		t.Errorf("granted_at = %d, want preserved %d", g.GrantedAt, grantedAt)
	}
}

func TestAuthorizePOST_AllowNoSession_RedirectsExpired(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	clientID, _ := seedOAuthClient(t, app)

	w := doFormRequest(t, router, http.MethodPost, "/authorize", url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {"http://localhost:3000/cb"},
		"response_type":         {"code"},
		"code_challenge":        {authorizeTestChallenge()},
		"code_challenge_method": {"S256"},
		"state":                 {"st"},
		"decision":              {"allow"},
	}, nil, nil)
	if w.Code != http.StatusFound {
		t.Fatalf("want 302, got %d: %s", w.Code, w.Body.String())
	}
	loc := w.Header().Get("Location")
	if !strings.HasPrefix(loc, "http://localhost:3001/accounts/?return_to=") {
		t.Fatalf("location = %q", loc)
	}
	if !strings.HasSuffix(loc, "&expired=1") {
		t.Errorf("missing expired=1: %q", loc)
	}
	u, _ := url.Parse(loc)
	rt, err := url.Parse(u.Query().Get("return_to"))
	if err != nil {
		t.Fatalf("parse return_to: %v", err)
	}
	if rt.Path != "/authorize" {
		t.Errorf("return_to path = %q", rt.Path)
	}
	for _, k := range []string{"client_id", "redirect_uri", "code_challenge", "code_challenge_method", "state"} {
		if rt.Query().Get(k) == "" {
			t.Errorf("return_to missing %s: %q", k, rt.String())
		}
	}
}

func TestAuthorizePOST_DenyLeavesGrantUntouched(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	clientID, _ := seedOAuthClient(t, app)
	username, _, _ := seedAccount(t, app.DB)
	grantedAt := time.Now().Add(-time.Hour).UnixMilli()
	if err := db.UpsertOAuthGrant(app.DB, username, clientID, true, grantedAt); err != nil {
		t.Fatalf("UpsertOAuthGrant: %v", err)
	}

	w := doFormRequest(t, router, http.MethodPost, "/authorize", url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {"http://localhost:3000/cb"},
		"response_type":         {"code"},
		"code_challenge":        {authorizeTestChallenge()},
		"code_challenge_method": {"S256"},
		"decision":              {"deny"},
	}, nil, nil)
	if w.Code != http.StatusFound {
		t.Fatalf("want 302, got %d", w.Code)
	}
	if loc := w.Header().Get("Location"); !strings.Contains(loc, "error=access_denied") {
		t.Errorf("redirect = %q", loc)
	}
	g, _ := db.GetOAuthGrant(app.DB, username, clientID)
	if g == nil || !g.Remember || g.GrantedAt != grantedAt {
		t.Errorf("deny must leave grant untouched: %+v", g)
	}
}

func TestAuthorizePOST_UnknownClient_BadRequest(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)

	w := doFormRequest(t, router, http.MethodPost, "/authorize", url.Values{
		"client_id":             {"nosuchclient"},
		"redirect_uri":          {"http://localhost:3000/cb"},
		"code_challenge":        {authorizeTestChallenge()},
		"code_challenge_method": {"S256"},
		"decision":              {"allow"},
	}, nil, nil)
	if w.Code != http.StatusBadRequest {
		t.Errorf("want 400, got %d", w.Code)
	}
}

func TestAuthorizeCSSCopiesSPAStylesheet(t *testing.T) {
	spa, err := os.ReadFile("../../src/index.css")
	if err != nil {
		t.Fatalf("read SPA stylesheet: %v", err)
	}
	if string(spa) != authorizeCSSRaw {
		t.Error("internal/handler/assets/authorize.css must match src/index.css (copy it to keep tokens in sync)")
	}
	for _, token := range []string{
		"--bg: #0a0e19", "--bg: #f7f5f0", "--accent: #8b5cf6",
		"--accent: #a8e6b3", "--accent-text: #2f6d4f",
	} {
		if !strings.Contains(authorizeCSSRaw, token) {
			t.Errorf("authorize stylesheet missing canonical token %q", token)
		}
	}
}
