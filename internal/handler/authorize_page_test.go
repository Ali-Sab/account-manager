package handler

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
)

func authorizeTestChallenge() string {
	h := sha256.Sum256([]byte("testverifier12345678901234567890123456789012345"))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func TestAuthorizeGET_PageShellAndRequestPlate(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	clientID, _ := seedOAuthClient(t, app)

	path := "/authorize?client_id=" + clientID +
		"&redirect_uri=" + url.QueryEscape("http://localhost:3000/cb") +
		"&response_type=code" +
		"&code_challenge=" + authorizeTestChallenge() +
		"&code_challenge_method=S256"

	w := doRequest(t, router, http.MethodGet, path, nil, nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d", w.Code)
	}
	if cc := w.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("want Cache-Control no-store, got %q", cc)
	}
	body := w.Body.String()
	for _, want := range []string{
		"Authorize Test App",
		"This request",
		"<dt>Client</dt>",
		"Test App",
		"<dt>Returns to</dt>",
		"http://localhost:3000/cb",
		"<dt>Shares</dt>",
		"Your username and whether you’re an admin",
		"<dt>Never sees</dt>",
		"Your password, email or passkeys",
		`name="decision" value="allow"`,
		"Sign in &amp; allow",
		`name="decision" value="deny"`,
		"Cancel",
		`name="password"`,
		`name="totp"`,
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
			t.Errorf("authorize page missing %q", want)
		}
	}
	for _, unwanted := range []string{
		"fonts.googleapis",
		"fonts.gstatic",
		`url("/accounts/fonts/`,
		"Log in &amp; Allow",
	} {
		if strings.Contains(body, unwanted) {
			t.Errorf("authorize page must not contain %q", unwanted)
		}
	}
}

func TestAuthorizePOST_WrongPassword_KeepsUsernameAndErrorState(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	clientID, _ := seedOAuthClient(t, app)
	username, _, _ := seedAccount(t, app.DB)

	w := doFormRequest(t, router, http.MethodPost, "/authorize", url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {"http://localhost:3000/cb"},
		"code_challenge":        {authorizeTestChallenge()},
		"code_challenge_method": {"S256"},
		"decision":              {"allow"},
		"username":              {username},
		"password":              {"wrongpass"},
		"totp":                  {"000000"},
	}, nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("want 200 (re-render), got %d", w.Code)
	}
	body := w.Body.String()
	for _, want := range []string{
		`role="alert"`,
		"Incorrect username or password.",
		`value="` + username + `"`,
		`aria-invalid="true"`,
		`aria-describedby="form-alert"`,
		"autofocus",
		"Authorize Test App",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("re-rendered error page missing %q", want)
		}
	}
	if strings.Contains(body, "wrongpass") {
		t.Error("password value must not be echoed")
	}
}

func TestAuthorizePOST_WrongTOTP_KeepsUsernameAndErrorState(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	clientID, _ := seedOAuthClient(t, app)
	username, password, _ := seedAccount(t, app.DB)

	w := doFormRequest(t, router, http.MethodPost, "/authorize", url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {"http://localhost:3000/cb"},
		"code_challenge":        {authorizeTestChallenge()},
		"code_challenge_method": {"S256"},
		"decision":              {"allow"},
		"username":              {username},
		"password":              {password},
		"totp":                  {"000000"},
	}, nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("want 200 (re-render), got %d", w.Code)
	}
	body := w.Body.String()
	for _, want := range []string{
		`role="alert"`,
		authorizeWrongTOTPText,
		`value="` + username + `"`,
		`id="totp" name="totp"`,
		`aria-invalid="true"`,
		`aria-describedby="form-alert totp-hint"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("re-rendered TOTP error page missing %q", want)
		}
	}
	// Check visible copy, not inlined base64 fonts.
	if strings.Contains(body, "2FA code") || strings.Contains(body, "Incorrect 2FA") {
		t.Error("page should not use 2FA jargon")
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
