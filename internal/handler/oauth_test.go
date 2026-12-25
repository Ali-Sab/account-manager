package handler

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"account-manager/internal/auth"
	"account-manager/internal/db"

	"github.com/golang-jwt/jwt/v5"
	"github.com/pquerna/otp/totp"
)

func seedOAuthClient(t *testing.T, app *App) (clientID, clientSecret string) {
	t.Helper()
	clientID = "test-client"
	clientSecret = "supersecret"
	h := sha256.Sum256([]byte(clientSecret))
	hash := hex.EncodeToString(h[:])
	db.UpsertOAuthClient(app.DB, &db.OAuthClient{ //nolint:errcheck
		ClientID:         clientID,
		ClientSecretHash: hash,
		RedirectURIs:     []string{"http://localhost:3000/cb"},
		Name:             "Test App",
		Audience:         "gamebacklog",
	})
	return clientID, clientSecret
}

func TestOAuthAuthorizationServer(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)

	w := doRequest(t, router, http.MethodGet, "/.well-known/oauth-authorization-server", nil, nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d", w.Code)
	}
	var resp map[string]any
	decodeJSON(t, w.Body, &resp)
	for _, field := range []string{"issuer", "authorization_endpoint", "token_endpoint", "jwks_uri"} {
		if resp[field] == "" || resp[field] == nil {
			t.Errorf("missing field %q in authorization server metadata", field)
		}
	}
	claimsSupported, ok := resp["claims_supported"].([]any)
	if !ok {
		t.Fatalf("claims_supported missing or not an array: %v", resp["claims_supported"])
	}
	for _, want := range []string{"iss", "sub", "aud", "exp", "iat", "admin", "uid"} {
		found := false
		for _, c := range claimsSupported {
			if c == want {
				found = true
			}
		}
		if !found {
			t.Errorf("claims_supported %v missing %q", claimsSupported, want)
		}
	}
}

const authorizeWrongTOTPText = "That code didn’t work. Codes change every 30 seconds — try the current one."

func TestAuthorizeGET_NoSession_ShowsConsent(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	clientID, _ := seedOAuthClient(t, app)

	// Build PKCE parameters.
	verifier := "testverifier12345678901234567890123456789012345"
	h := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(h[:])

	path := "/authorize?client_id=" + clientID +
		"&redirect_uri=" + url.QueryEscape("http://localhost:3000/cb") +
		"&response_type=code" +
		"&code_challenge=" + challenge +
		"&code_challenge_method=S256"

	w := doRequest(t, router, http.MethodGet, path, nil, nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("want 200 (consent page), got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Authorize") {
		t.Error("expected consent page HTML")
	}
}

func TestAuthorizeGET_WithRefreshCookie_Redirects(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	clientID, _ := seedOAuthClient(t, app)
	seedAccount(t, app.DB)

	// Plant a valid refresh token in the DB.
	rt := "validcookie"
	db.SaveRefreshToken(app.DB, rt, time.Now().Add(time.Hour).UnixMilli(), "alice") //nolint:errcheck

	verifier := "testverifier12345678901234567890123456789012345"
	h := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(h[:])

	path := "/authorize?client_id=" + clientID +
		"&redirect_uri=" + url.QueryEscape("http://localhost:3000/cb") +
		"&response_type=code" +
		"&code_challenge=" + challenge +
		"&code_challenge_method=S256"

	w := doRequest(t, router, http.MethodGet, path, nil,
		[]*http.Cookie{{Name: "refreshToken", Value: rt}}, nil)
	if w.Code != http.StatusFound {
		t.Fatalf("want 302, got %d: %s", w.Code, w.Body.String())
	}
	location := w.Header().Get("Location")
	if !strings.Contains(location, "code=") {
		t.Errorf("expected code in redirect, got %s", location)
	}
}

func TestTokenEndpoint_AuthCodeGrant(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	clientID, clientSecret := seedOAuthClient(t, app)
	seedAccount(t, app.DB)

	// Plant an auth code.
	verifier := "testverifier12345678901234567890123456789012345"
	h := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(h[:])

	code := "authcode123"
	db.SaveOAuthAuthCode(app.DB, code, clientID, "http://localhost:3000/cb", challenge, "S256", time.Now().Add(5*time.Minute).UnixMilli(), "alice") //nolint:errcheck

	w := doRequest(t, router, http.MethodPost, "/token",
		jsonBody(t, map[string]string{
			"grant_type":    "authorization_code",
			"code":          code,
			"redirect_uri":  "http://localhost:3000/cb",
			"code_verifier": verifier,
			"client_id":     clientID,
			"client_secret": clientSecret,
		}), nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("token: want 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int    `json:"expires_in"`
	}
	decodeJSON(t, w.Body, &resp)
	if resp.AccessToken == "" {
		t.Error("expected access_token")
	}
	if resp.RefreshToken == "" {
		t.Error("expected refresh_token")
	}
}

func TestTokenEndpoint_ReplayCode(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	clientID, clientSecret := seedOAuthClient(t, app)
	seedAccount(t, app.DB)

	verifier := "testverifier12345678901234567890123456789012345"
	h := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(h[:])

	code := "replaycode"
	db.SaveOAuthAuthCode(app.DB, code, clientID, "http://localhost:3000/cb", challenge, "S256", time.Now().Add(5*time.Minute).UnixMilli(), "alice") //nolint:errcheck

	body := map[string]string{
		"grant_type":    "authorization_code",
		"code":          code,
		"redirect_uri":  "http://localhost:3000/cb",
		"code_verifier": verifier,
		"client_id":     clientID,
		"client_secret": clientSecret,
	}
	// First use succeeds.
	w1 := doRequest(t, router, http.MethodPost, "/token", jsonBody(t, body), nil, nil)
	if w1.Code != http.StatusOK {
		t.Fatalf("first token: want 200, got %d", w1.Code)
	}
	// Second use is rejected.
	w2 := doRequest(t, router, http.MethodPost, "/token", jsonBody(t, body), nil, nil)
	if w2.Code != http.StatusBadRequest {
		t.Errorf("replay: want 400, got %d", w2.Code)
	}
}

func TestTokenEndpoint_WrongClientSecret(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	clientID, _ := seedOAuthClient(t, app)

	w := doRequest(t, router, http.MethodPost, "/token",
		jsonBody(t, map[string]string{
			"grant_type":    "authorization_code",
			"code":          "x",
			"redirect_uri":  "http://localhost:3000/cb",
			"code_verifier": "x",
			"client_id":     clientID,
			"client_secret": "wrongsecret",
		}), nil, nil)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("want 401, got %d", w.Code)
	}
}

func TestTokenEndpoint_RefreshTokenGrant(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	clientID, clientSecret := seedOAuthClient(t, app)
	seedAccount(t, app.DB)

	// Plant a refresh token.
	rt := "plainrefreshtoken"
	h := sha256.Sum256([]byte(rt))
	rtHash := hex.EncodeToString(h[:])
	db.SaveOAuthRefreshToken(app.DB, rtHash, clientID, time.Now().Add(365*24*time.Hour).UnixMilli(), "alice") //nolint:errcheck

	w := doRequest(t, router, http.MethodPost, "/token",
		jsonBody(t, map[string]string{
			"grant_type":    "refresh_token",
			"refresh_token": rt,
			"client_id":     clientID,
			"client_secret": clientSecret,
		}), nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("refresh grant: want 200, got %d: %s", w.Code, w.Body.String())
	}

	// Replay should fail (rotated).
	w2 := doRequest(t, router, http.MethodPost, "/token",
		jsonBody(t, map[string]string{
			"grant_type":    "refresh_token",
			"refresh_token": rt,
			"client_id":     clientID,
			"client_secret": clientSecret,
		}), nil, nil)
	if w2.Code != http.StatusBadRequest {
		t.Errorf("refresh token replay: want 400, got %d", w2.Code)
	}
}

func TestJWKS(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)

	w := doRequest(t, router, http.MethodGet, "/.well-known/jwks.json", nil, nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d", w.Code)
	}
	var resp struct {
		Keys []map[string]any `json:"keys"`
	}
	decodeJSON(t, w.Body, &resp)
	if len(resp.Keys) == 0 {
		t.Fatal("expected at least one key in JWKS")
	}
	k := resp.Keys[0]
	if k["kty"] != "RSA" {
		t.Errorf("expected kty=RSA, got %v", k["kty"])
	}
}

// ─── AuthorizePOST ────────────────────────────────────────────────────────────

// buildPKCE returns a (verifier, challenge) pair long enough to pass RFC 7636.
func buildPKCE() (verifier, challenge string) {
	verifier = "testverifier12345678901234567890123456789012345"
	h := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(h[:])
	return
}

func TestAuthorizePOST_ValidCredentials(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	clientID, _ := seedOAuthClient(t, app)
	username, password, totpSecret := seedAccount(t, app.DB)
	verifier, challenge := buildPKCE()

	code, _ := generateTOTP(totpSecret)
	w := doFormRequest(t, router, http.MethodPost, "/authorize", url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {"http://localhost:3000/cb"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {"mystate"},
		"decision":              {"allow"},
		"username":              {username},
		"password":              {password},
		"totp":                  {code},
	}, nil, nil)
	if w.Code != http.StatusFound {
		t.Fatalf("want 302, got %d: %s", w.Code, w.Body.String())
	}
	loc := w.Header().Get("Location")
	if !strings.Contains(loc, "code=") {
		t.Errorf("expected code in redirect location, got %s", loc)
	}
	if !strings.Contains(loc, "state=mystate") {
		t.Errorf("expected state in redirect location, got %s", loc)
	}
	_ = verifier
}

func TestAuthorizePOST_WrongPassword(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	clientID, _ := seedOAuthClient(t, app)
	username, _, _ := seedAccount(t, app.DB)
	_, challenge := buildPKCE()

	w := doFormRequest(t, router, http.MethodPost, "/authorize", url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {"http://localhost:3000/cb"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"decision":              {"allow"},
		"username":              {username},
		"password":              {"wrongpass"},
		"totp":                  {"000000"},
	}, nil, nil)
	// Re-renders consent page with error — not a redirect.
	if w.Code != http.StatusOK {
		t.Errorf("want 200 (re-render), got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Incorrect") {
		t.Error("expected error message in re-rendered form")
	}
}

func TestAuthorizePOST_WrongTOTP(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	clientID, _ := seedOAuthClient(t, app)
	username, password, _ := seedAccount(t, app.DB)
	_, challenge := buildPKCE()

	w := doFormRequest(t, router, http.MethodPost, "/authorize", url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {"http://localhost:3000/cb"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"decision":              {"allow"},
		"username":              {username},
		"password":              {password},
		"totp":                  {"000000"},
	}, nil, nil)
	if w.Code != http.StatusOK {
		t.Errorf("want 200 (re-render), got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), authorizeWrongTOTPText) {
		t.Error("expected authenticator code error message in re-rendered form")
	}
}

func TestAuthorizePOST_DenyDecision(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	clientID, _ := seedOAuthClient(t, app)
	_, challenge := buildPKCE()

	w := doFormRequest(t, router, http.MethodPost, "/authorize", url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {"http://localhost:3000/cb"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {"s"},
		"decision":              {"deny"},
	}, nil, nil)
	if w.Code != http.StatusFound {
		t.Fatalf("want 302 on deny, got %d", w.Code)
	}
	loc := w.Header().Get("Location")
	if !strings.Contains(loc, "error=access_denied") {
		t.Errorf("expected access_denied in redirect, got %s", loc)
	}
}

func TestAuthorizePOST_UnknownClient(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	_, challenge := buildPKCE()

	w := doFormRequest(t, router, http.MethodPost, "/authorize", url.Values{
		"client_id":             {"nosuchclient"},
		"redirect_uri":          {"http://localhost:3000/cb"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"decision":              {"allow"},
	}, nil, nil)
	if w.Code != http.StatusBadRequest {
		t.Errorf("want 400 for unknown client, got %d", w.Code)
	}
}

// ─── Token edge cases ─────────────────────────────────────────────────────────

func TestTokenEndpoint_ExpiredCode(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	clientID, clientSecret := seedOAuthClient(t, app)
	seedAccount(t, app.DB)

	verifier, challenge := buildPKCE()
	code := "expiredcode"
	db.SaveOAuthAuthCode(app.DB, code, clientID, "http://localhost:3000/cb", challenge, "S256",
		time.Now().Add(-time.Minute).UnixMilli(), "alice") //nolint:errcheck

	w := doRequest(t, router, http.MethodPost, "/token",
		jsonBody(t, map[string]string{
			"grant_type":    "authorization_code",
			"code":          code,
			"redirect_uri":  "http://localhost:3000/cb",
			"code_verifier": verifier,
			"client_id":     clientID,
			"client_secret": clientSecret,
		}), nil, nil)
	if w.Code != http.StatusBadRequest {
		t.Errorf("want 400 for expired code, got %d", w.Code)
	}
}

func TestTokenEndpoint_RedirectURIMismatch(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	clientID, clientSecret := seedOAuthClient(t, app)
	seedAccount(t, app.DB)

	verifier, challenge := buildPKCE()
	code := "mismatchcode"
	db.SaveOAuthAuthCode(app.DB, code, clientID, "http://localhost:3000/cb", challenge, "S256",
		time.Now().Add(5*time.Minute).UnixMilli(), "alice") //nolint:errcheck

	w := doRequest(t, router, http.MethodPost, "/token",
		jsonBody(t, map[string]string{
			"grant_type":    "authorization_code",
			"code":          code,
			"redirect_uri":  "http://attacker.com/steal", // different URI
			"code_verifier": verifier,
			"client_id":     clientID,
			"client_secret": clientSecret,
		}), nil, nil)
	if w.Code != http.StatusBadRequest {
		t.Errorf("want 400 for redirect_uri mismatch, got %d", w.Code)
	}
}

func TestTokenEndpoint_PKCEVerifierTooShort(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	clientID, clientSecret := seedOAuthClient(t, app)
	seedAccount(t, app.DB)

	shortVerifier := "tooshort"
	h := sha256.Sum256([]byte(shortVerifier))
	challenge := base64.RawURLEncoding.EncodeToString(h[:])
	code := "shortvercode"
	db.SaveOAuthAuthCode(app.DB, code, clientID, "http://localhost:3000/cb", challenge, "S256",
		time.Now().Add(5*time.Minute).UnixMilli(), "alice") //nolint:errcheck

	w := doRequest(t, router, http.MethodPost, "/token",
		jsonBody(t, map[string]string{
			"grant_type":    "authorization_code",
			"code":          code,
			"redirect_uri":  "http://localhost:3000/cb",
			"code_verifier": shortVerifier, // < 43 chars
			"client_id":     clientID,
			"client_secret": clientSecret,
		}), nil, nil)
	if w.Code != http.StatusBadRequest {
		t.Errorf("want 400 for short PKCE verifier, got %d", w.Code)
	}
}

func TestTokenEndpoint_PKCEVerifierMismatch(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	clientID, clientSecret := seedOAuthClient(t, app)
	seedAccount(t, app.DB)

	verifier, challenge := buildPKCE()
	code := "mismatchvercode"
	db.SaveOAuthAuthCode(app.DB, code, clientID, "http://localhost:3000/cb", challenge, "S256",
		time.Now().Add(5*time.Minute).UnixMilli(), "alice") //nolint:errcheck

	wrongVerifier := strings.Repeat("x", 43) // right length, wrong value
	w := doRequest(t, router, http.MethodPost, "/token",
		jsonBody(t, map[string]string{
			"grant_type":    "authorization_code",
			"code":          code,
			"redirect_uri":  "http://localhost:3000/cb",
			"code_verifier": wrongVerifier,
			"client_id":     clientID,
			"client_secret": clientSecret,
		}), nil, nil)
	if w.Code != http.StatusBadRequest {
		t.Errorf("want 400 for verifier mismatch, got %d", w.Code)
	}
	_ = verifier
}

func TestTokenEndpoint_UnknownGrantType(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	clientID, clientSecret := seedOAuthClient(t, app)

	w := doRequest(t, router, http.MethodPost, "/token",
		jsonBody(t, map[string]string{
			"grant_type":    "password", // unsupported
			"client_id":     clientID,
			"client_secret": clientSecret,
		}), nil, nil)
	if w.Code != http.StatusBadRequest {
		t.Errorf("want 400 for unknown grant_type, got %d", w.Code)
	}
}

func TestTokenEndpoint_MissingClientSecret(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	clientID, _ := seedOAuthClient(t, app)

	w := doRequest(t, router, http.MethodPost, "/token",
		jsonBody(t, map[string]string{
			"grant_type": "authorization_code",
			"client_id":  clientID,
			// no client_secret
		}), nil, nil)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("want 401 for missing client_secret, got %d", w.Code)
	}
}

// ─── CORS headers ─────────────────────────────────────────────────────────────

func TestDiscoveryCORS_JWKSHasHeaders(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)

	w := doRequest(t, router, http.MethodGet, "/.well-known/jwks.json", nil, nil,
		map[string]string{"Origin": "https://example.com"})
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d", w.Code)
	}
	if w.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Errorf("expected CORS header on JWKS, got %q", w.Header().Get("Access-Control-Allow-Origin"))
	}
}

func TestTokenEndpoint_NoCORSHeaders(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	clientID, clientSecret := seedOAuthClient(t, app)

	w := doRequest(t, router, http.MethodPost, "/token",
		jsonBody(t, map[string]string{
			"grant_type":    "authorization_code",
			"client_id":     clientID,
			"client_secret": clientSecret,
		}), nil, map[string]string{"Origin": "https://attacker.com"})
	// No CORS header should be set on /token regardless of response code.
	if got := w.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("token endpoint must not set CORS header, got %q", got)
	}
}

func TestAuthorizeEndpoint_NoCORSHeaders(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	clientID, _ := seedOAuthClient(t, app)
	_, challenge := buildPKCE()

	path := "/authorize?client_id=" + clientID +
		"&redirect_uri=" + url.QueryEscape("http://localhost:3000/cb") +
		"&response_type=code" +
		"&code_challenge=" + challenge +
		"&code_challenge_method=S256"

	w := doRequest(t, router, http.MethodGet, path, nil, nil,
		map[string]string{"Origin": "https://attacker.com"})
	if got := w.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("authorize endpoint must not set CORS header, got %q", got)
	}
}

// generateTOTP is a local helper so oauth_test.go doesn't need to import totp directly
// (totp is already used via the shared test package; this avoids an unused-import error
// when the function is called from within this file).
func generateTOTP(secret string) (string, error) {
	return totp.GenerateCode(secret, time.Now())
}

// accessClaims parses the claims of a JWT without verifying the signature.
func accessClaims(t *testing.T, tok string) *auth.Claims {
	t.Helper()
	claims := &auth.Claims{}
	if _, _, err := jwt.NewParser().ParseUnverified(tok, claims); err != nil {
		t.Fatalf("parse access token: %v", err)
	}
	return claims
}

// accessPayload parses the raw claims of a JWT without verifying the signature.
func accessPayload(t *testing.T, tok string) map[string]any {
	t.Helper()
	m := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(tok, m); err != nil {
		t.Fatalf("parse access token: %v", err)
	}
	return m
}

// exchangeAuthCode plants an auth code for username and redeems it at /token.
func exchangeAuthCode(t *testing.T, app *App, username string) (code int, body string, accessToken string) {
	t.Helper()
	router := buildRouter(app)
	clientID, clientSecret := seedOAuthClient(t, app)

	verifier := "testverifier12345678901234567890123456789012345"
	h := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(h[:])

	authCode := "authcode-" + username
	db.SaveOAuthAuthCode(app.DB, authCode, clientID, "http://localhost:3000/cb", challenge, "S256", time.Now().Add(5*time.Minute).UnixMilli(), username) //nolint:errcheck

	w := doRequest(t, router, http.MethodPost, "/token",
		jsonBody(t, map[string]string{
			"grant_type":    "authorization_code",
			"code":          authCode,
			"redirect_uri":  "http://localhost:3000/cb",
			"code_verifier": verifier,
			"client_id":     clientID,
			"client_secret": clientSecret,
		}), nil, nil)
	var resp struct {
		AccessToken string `json:"access_token"`
	}
	if w.Code == http.StatusOK {
		decodeJSON(t, strings.NewReader(w.Body.String()), &resp)
	}
	return w.Code, w.Body.String(), resp.AccessToken
}

func TestTokenEndpoint_AuthCodeGrant_AdminClaim(t *testing.T) {
	app := newTestApp(t)
	seedAccount(t, app.DB) // alice, IsAdmin: true

	code, body, tok := exchangeAuthCode(t, app, "alice")
	if code != http.StatusOK {
		t.Fatalf("token: want 200, got %d: %s", code, body)
	}
	claims := accessClaims(t, tok)
	if !claims.Admin {
		t.Error("expected admin=true for admin user")
	}
	if claims.Subject != "alice" {
		t.Errorf("expected subject alice, got %q", claims.Subject)
	}
	// The client audience is gamebacklog: the claim goes on every audience.
	if len(claims.Audience) != 1 || claims.Audience[0] != "gamebacklog" {
		t.Errorf("expected audience [gamebacklog], got %v", claims.Audience)
	}
	if got := accessPayload(t, tok)["admin"]; got != true {
		t.Errorf("expected payload admin=true, got %v", got)
	}
}

func TestTokenEndpoint_AuthCodeGrant_NonAdminNoClaim(t *testing.T) {
	app := newTestApp(t)
	seedAccount(t, app.DB)
	if err := db.CreateUser(app.DB, &db.User{
		Username:  "bob",
		Hash:      "x",
		Salt:      "y",
		IsAdmin:   false,
		CreatedAt: time.Now().UnixMilli(),
	}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	code, body, tok := exchangeAuthCode(t, app, "bob")
	if code != http.StatusOK {
		t.Fatalf("token: want 200, got %d: %s", code, body)
	}
	if _, ok := accessPayload(t, tok)["admin"]; ok {
		t.Error("non-admin access token must not carry an admin claim")
	}
	if claims := accessClaims(t, tok); claims.Admin || claims.Subject != "bob" {
		t.Errorf("unexpected claims: admin=%v sub=%q", claims.Admin, claims.Subject)
	}
}

func TestTokenEndpoint_RefreshReReadsAdmin(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	clientID, clientSecret := seedOAuthClient(t, app)
	seedAccount(t, app.DB)

	refresh := func(rt string) (int, string, string) {
		h := sha256.Sum256([]byte(rt))
		db.SaveOAuthRefreshToken(app.DB, hex.EncodeToString(h[:]), clientID, time.Now().Add(365*24*time.Hour).UnixMilli(), "alice") //nolint:errcheck
		w := doRequest(t, router, http.MethodPost, "/token",
			jsonBody(t, map[string]string{
				"grant_type":    "refresh_token",
				"refresh_token": rt,
				"client_id":     clientID,
				"client_secret": clientSecret,
			}), nil, nil)
		var resp struct {
			AccessToken string `json:"access_token"`
		}
		if w.Code == http.StatusOK {
			decodeJSON(t, strings.NewReader(w.Body.String()), &resp)
		}
		return w.Code, w.Body.String(), resp.AccessToken
	}

	// While alice is admin the refreshed token carries the claim.
	code, body, tok := refresh("refresh-while-admin")
	if code != http.StatusOK {
		t.Fatalf("refresh (admin): want 200, got %d: %s", code, body)
	}
	if !accessClaims(t, tok).Admin {
		t.Error("expected admin=true on refresh while user is admin")
	}

	// Demote alice; the next refresh must drop the claim.
	user, err := db.GetUser(app.DB, "alice")
	if err != nil || user == nil {
		t.Fatalf("GetUser: %v %v", user, err)
	}
	user.IsAdmin = false
	if err := db.UpdateUser(app.DB, user); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
	code, body, tok = refresh("refresh-after-demotion")
	if code != http.StatusOK {
		t.Fatalf("refresh (demoted): want 200, got %d: %s", code, body)
	}
	if _, ok := accessPayload(t, tok)["admin"]; ok {
		t.Error("demoted user's refreshed token must not carry an admin claim")
	}
}

func TestTokenEndpoint_DeletedUserInvalidGrant(t *testing.T) {
	app := newTestApp(t)
	seedAccount(t, app.DB)

	code, body, _ := exchangeAuthCode(t, app, "ghost")
	if code != http.StatusBadRequest {
		t.Fatalf("want 400, got %d: %s", code, body)
	}
	if !strings.Contains(body, "invalid_grant") {
		t.Errorf("expected invalid_grant, got %s", body)
	}
	if strings.Contains(body, "access_token") {
		t.Errorf("response must not contain an access_token: %s", body)
	}
}

// ─── OAuth access token uid claim and /token error handling ───────────────────

// verifiedAccessPayload verifies a token with the app public key and returns its claims.
func verifiedAccessPayload(t *testing.T, app *App, tok string) jwt.MapClaims {
	t.Helper()
	claims := jwt.MapClaims{}
	if _, err := jwt.ParseWithClaims(tok, claims, func(*jwt.Token) (any, error) {
		return app.Keys.Public, nil
	}); err != nil {
		t.Fatalf("verify access token: %v", err)
	}
	return claims
}

func TestTokenEndpoint_AuthCodeGrant_UIDClaim(t *testing.T) {
	app := newTestApp(t)
	seedAccount(t, app.DB)

	code, body, tok := exchangeAuthCode(t, app, "alice")
	if code != http.StatusOK {
		t.Fatalf("token: want 200, got %d: %s", code, body)
	}
	user, err := db.GetUser(app.DB, "alice")
	if err != nil || user == nil {
		t.Fatalf("GetUser: %v %v", user, err)
	}
	if got := verifiedAccessPayload(t, app, tok)["uid"]; got != float64(user.ID) {
		t.Errorf("uid = %v, want %d", got, user.ID)
	}
}

func TestTokenEndpoint_RefreshGrant_UIDClaim(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	clientID, clientSecret := seedOAuthClient(t, app)
	seedAccount(t, app.DB)

	user, err := db.GetUser(app.DB, "alice")
	if err != nil || user == nil {
		t.Fatalf("GetUser: %v %v", user, err)
	}
	rt := "uid-refresh-token"
	h := sha256.Sum256([]byte(rt))
	db.SaveOAuthRefreshToken(app.DB, hex.EncodeToString(h[:]), clientID, time.Now().Add(24*time.Hour).UnixMilli(), "alice") //nolint:errcheck

	w := doRequest(t, router, http.MethodPost, "/token",
		jsonBody(t, map[string]string{
			"grant_type":    "refresh_token",
			"refresh_token": rt,
			"client_id":     clientID,
			"client_secret": clientSecret,
		}), nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("refresh: want 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp struct {
		AccessToken string `json:"access_token"`
	}
	decodeJSON(t, w.Body, &resp)
	if got := verifiedAccessPayload(t, app, resp.AccessToken)["uid"]; got != float64(user.ID) {
		t.Errorf("uid = %v, want %d", got, user.ID)
	}
}

func TestTokenEndpoint_Refresh_DBError(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	clientID, clientSecret := seedOAuthClient(t, app)
	seedAccount(t, app.DB)

	if _, err := app.DB.Exec("DROP TABLE oauth_refresh_tokens"); err != nil {
		t.Fatalf("drop table: %v", err)
	}
	w := doRequest(t, router, http.MethodPost, "/token",
		jsonBody(t, map[string]string{
			"grant_type":    "refresh_token",
			"refresh_token": "anything",
			"client_id":     clientID,
			"client_secret": clientSecret,
		}), nil, nil)
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "server_error") {
		t.Errorf("want 500 server_error, got %d: %s", w.Code, w.Body.String())
	}
}

func TestTokenEndpoint_Refresh_SaveError(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	clientID, clientSecret := seedOAuthClient(t, app)
	seedAccount(t, app.DB)

	rt := "save-error-token"
	h := sha256.Sum256([]byte(rt))
	db.SaveOAuthRefreshToken(app.DB, hex.EncodeToString(h[:]), clientID, time.Now().Add(24*time.Hour).UnixMilli(), "alice") //nolint:errcheck
	if _, err := app.DB.Exec(`CREATE TRIGGER abort_refresh_insert BEFORE INSERT ON oauth_refresh_tokens
		BEGIN SELECT RAISE(ABORT, 'refresh insert blocked'); END`); err != nil {
		t.Fatalf("create trigger: %v", err)
	}

	w := doRequest(t, router, http.MethodPost, "/token",
		jsonBody(t, map[string]string{
			"grant_type":    "refresh_token",
			"refresh_token": rt,
			"client_id":     clientID,
			"client_secret": clientSecret,
		}), nil, nil)
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "server_error") {
		t.Errorf("want 500 server_error, got %d: %s", w.Code, w.Body.String())
	}
	if oauthRefreshTokenExists(t, app, hex.EncodeToString(h[:])) {
		t.Error("rotated old refresh token must stay deleted when the new token fails to save")
	}
	if strings.Contains(w.Body.String(), "access_token") {
		t.Errorf("response must not contain an access_token: %s", w.Body.String())
	}
}

func TestTokenEndpoint_AuthCode_SaveError(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	clientID, clientSecret := seedOAuthClient(t, app)
	seedAccount(t, app.DB)

	verifier, challenge := buildPKCE()
	code := "save-error-code"
	db.SaveOAuthAuthCode(app.DB, code, clientID, "http://localhost:3000/cb", challenge, "S256",
		time.Now().Add(5*time.Minute).UnixMilli(), "alice") //nolint:errcheck
	if _, err := app.DB.Exec(`CREATE TRIGGER abort_refresh_insert BEFORE INSERT ON oauth_refresh_tokens
		BEGIN SELECT RAISE(ABORT, 'refresh insert blocked'); END`); err != nil {
		t.Fatalf("create trigger: %v", err)
	}

	w := doRequest(t, router, http.MethodPost, "/token",
		jsonBody(t, map[string]string{
			"grant_type":    "authorization_code",
			"code":          code,
			"redirect_uri":  "http://localhost:3000/cb",
			"code_verifier": verifier,
			"client_id":     clientID,
			"client_secret": clientSecret,
		}), nil, nil)
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "server_error") {
		t.Errorf("want 500 server_error, got %d: %s", w.Code, w.Body.String())
	}
}
