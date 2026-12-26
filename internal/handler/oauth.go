package handler

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"account-manager/internal/auth"
	"account-manager/internal/db"
	"account-manager/internal/middleware"
)

// ─── Helpers ──────────────────────────────────────────────────────────────────

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return fmt.Sprintf("%x", h)
}

func sha256Base64URL(s string) string {
	h := sha256.Sum256([]byte(s))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func timingSafeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// DiscoveryCORS adds permissive CORS headers for read-only discovery endpoints
// (/.well-known/*, /jwks.json). It must NOT be applied to /authorize or /token.
func DiscoveryCORS(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// ─── Discovery endpoints ──────────────────────────────────────────────────────

// GET /.well-known/oauth-protected-resource[/*]
func (a *App) OAuthProtectedResource(w http.ResponseWriter, r *http.Request) {
	issuer := a.Cfg.JWTIssuer
	suffix := strings.TrimPrefix(r.URL.Path, "/.well-known/oauth-protected-resource")
	if suffix == "" {
		suffix = "/mcp"
	}
	w.Header().Set("Cache-Control", "no-store")
	jsonOK(w, map[string]any{
		"resource":              issuer + suffix,
		"authorization_servers": []string{issuer},
	})
}

// GET /.well-known/oauth-authorization-server
func (a *App) OAuthAuthorizationServer(w http.ResponseWriter, r *http.Request) {
	issuer := a.Cfg.JWTIssuer
	w.Header().Set("Cache-Control", "no-store")
	jsonOK(w, map[string]any{
		"issuer":                                issuer,
		"authorization_endpoint":                issuer + "/authorize",
		"token_endpoint":                        issuer + "/token",
		"jwks_uri":                              issuer + "/.well-known/jwks.json",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_post"},
		"claims_supported":                      []string{"iss", "sub", "aud", "exp", "iat", "admin", "uid"},
		"end_session_endpoint":                  issuer + "/logout",
	})
}

// ─── Authorization endpoint ───────────────────────────────────────────────────

// authedUserFromCookie returns the username of the user whose refreshToken cookie
// is present and valid, enabling SSO auto-issue on the authorize endpoint.
func (a *App) authedUserFromCookie(r *http.Request) (string, bool) {
	cookie, err := r.Cookie("refreshToken")
	if err != nil || cookie.Value == "" {
		return "", false
	}
	username, valid := db.ValidateRefreshToken(a.DB, cookie.Value)
	return username, valid
}

// authorizeURL builds the public authorize URL for the current request query.
func (a *App) authorizeURL(rawQuery string) string {
	return a.Cfg.JWTIssuer + "/authorize?" + rawQuery
}

// spaHandoffURL builds the SPA handoff URL: /accounts/?return_to=<authorize URL>,
// optionally with expired=1.
func (a *App) spaHandoffURL(rawQuery string, expired bool) string {
	link, err := publicLink(a.Cfg.JWTIssuer, "return_to", a.authorizeURL(rawQuery))
	if err != nil {
		return spaBase
	}
	if expired {
		return link + "&expired=1"
	}
	return link
}

// redirectWithParams adds query parameters to redirectURI, keeping any query
// it already has, and encodes state safely.
func redirectWithParams(w http.ResponseWriter, r *http.Request, redirectURI string, params url.Values) {
	u, err := url.Parse(redirectURI)
	if err != nil {
		http.Error(w, "server_error", http.StatusInternalServerError)
		return
	}
	q := u.Query()
	for k, vs := range params {
		q.Del(k)
		for _, v := range vs {
			q.Add(k, v)
		}
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func redirectWithCode(w http.ResponseWriter, r *http.Request, redirectURI, code, state string) {
	q := url.Values{"code": {code}}
	if state != "" {
		q.Set("state", state)
	}
	redirectWithParams(w, r, redirectURI, q)
}

func redirectAccessDenied(w http.ResponseWriter, r *http.Request, redirectURI, state string) {
	q := url.Values{"error": {"access_denied"}}
	if state != "" {
		q.Set("state", state)
	}
	redirectWithParams(w, r, redirectURI, q)
}

// GET /authorize
func (a *App) AuthorizeGET(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	clientID := q.Get("client_id")
	redirectURI := q.Get("redirect_uri")
	responseType := q.Get("response_type")
	state := q.Get("state")
	codeChallenge := q.Get("code_challenge")
	codeChallengeMethod := q.Get("code_challenge_method")

	if responseType != "code" {
		http.Error(w, "unsupported_response_type", http.StatusBadRequest)
		return
	}
	client, _ := db.GetOAuthClient(a.DB, clientID)
	if client == nil {
		http.Error(w, "unknown_client", http.StatusBadRequest)
		return
	}
	if !contains(client.RedirectURIs, redirectURI) {
		http.Error(w, "invalid_redirect_uri", http.StatusBadRequest)
		return
	}
	if codeChallenge == "" || codeChallengeMethod != "S256" {
		http.Error(w, "pkce_required", http.StatusBadRequest)
		return
	}

	// Deny from the handoff: no session needed, just the validated request.
	if q.Get("decision") == "deny" {
		redirectAccessDenied(w, r, redirectURI, state)
		return
	}

	username, signedIn := a.authedUserFromCookie(r)
	if !signedIn {
		// The SPA owns the unauthenticated step.
		http.Redirect(w, r, a.spaHandoffURL(r.URL.RawQuery, false), http.StatusFound)
		return
	}

	grant, err := db.GetOAuthGrant(a.DB, username, clientID)
	if err != nil {
		http.Error(w, "server_error", http.StatusInternalServerError)
		return
	}
	if grant != nil && grant.Remember {
		code := randomHex(32)
		expiresAt := time.Now().Add(5 * time.Minute).UnixMilli()
		if err := db.SaveOAuthAuthCode(a.DB, code, clientID, redirectURI, codeChallenge, codeChallengeMethod, expiresAt, username); err != nil {
			http.Error(w, "server_error", http.StatusInternalServerError)
			return
		}
		_ = db.TouchOAuthGrant(a.DB, username, clientID, time.Now().UnixMilli())
		redirectWithCode(w, r, redirectURI, code, state)
		return
	}

	a.renderConsent(w, r, consentData{
		ClientName:          clientName(client),
		ClientID:            clientID,
		RedirectURI:         redirectURI,
		CodeChallenge:       codeChallenge,
		CodeChallengeMethod: codeChallengeMethod,
		State:               state,
		Username:            username,
		Remember:            grant == nil || grant.Remember,
	})
}

func clientName(c *db.OAuthClient) string {
	if c.Name != "" {
		return c.Name
	}
	return c.ClientID
}

type consentData struct {
	ClientName          string
	ClientID            string
	RedirectURI         string
	CodeChallenge       string
	CodeChallengeMethod string
	State               string
	Username            string
	Remember            bool
	ErrorMsg            string
	CSRFToken           string
}

func (a *App) renderConsent(w http.ResponseWriter, r *http.Request, data consentData) {
	user, _ := db.GetUser(a.DB, data.Username)
	isAdmin := user != nil && user.IsAdmin
	shortHost, fullHost := hostParts(r.Host)
	switchURL := a.Cfg.JWTIssuer + "/logout?post_logout_redirect_uri=" +
		url.QueryEscape(a.authorizeURL(a.authorizeQueryFromFields(data)))
	renderAuthorizePage(w, authorizePageData{
		ClientName:          data.ClientName,
		ClientID:            data.ClientID,
		RedirectURI:         data.RedirectURI,
		CodeChallenge:       data.CodeChallenge,
		CodeChallengeMethod: data.CodeChallengeMethod,
		State:               data.State,
		ErrorMsg:            data.ErrorMsg,
		Username:            data.Username,
		IsAdmin:             isAdmin,
		Remember:            data.Remember,
		SwitchURL:           switchURL,
		CSRFToken:           middleware.GenerateCSRFToken(w, r, a.Cfg.CsrfSecret, a.Cfg.IsProd),
		Host:                shortHost,
		HostFull:            fullHost,
	})
}

func (a *App) authorizeQueryFromFields(d consentData) string {
	v := url.Values{}
	v.Set("response_type", "code")
	v.Set("client_id", d.ClientID)
	v.Set("redirect_uri", d.RedirectURI)
	v.Set("code_challenge", d.CodeChallenge)
	v.Set("code_challenge_method", d.CodeChallengeMethod)
	if d.State != "" {
		v.Set("state", d.State)
	}
	return v.Encode()
}

// POST /authorize
func (a *App) AuthorizePOST(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid_request", http.StatusBadRequest)
		return
	}
	clientID := r.FormValue("client_id")
	redirectURI := r.FormValue("redirect_uri")
	responseType := r.FormValue("response_type")
	codeChallenge := r.FormValue("code_challenge")
	codeChallengeMethod := r.FormValue("code_challenge_method")
	state := r.FormValue("state")
	decision := r.FormValue("decision")

	// Mirror AuthorizeGET validation so a forged POST cannot skip PKCE.
	if responseType != "code" {
		http.Error(w, "unsupported_response_type", http.StatusBadRequest)
		return
	}
	client, _ := db.GetOAuthClient(a.DB, clientID)
	if client == nil {
		http.Error(w, "unknown_client", http.StatusBadRequest)
		return
	}
	if !contains(client.RedirectURIs, redirectURI) {
		http.Error(w, "invalid_redirect_uri", http.StatusBadRequest)
		return
	}
	if codeChallenge == "" || codeChallengeMethod != "S256" {
		http.Error(w, "pkce_required", http.StatusBadRequest)
		return
	}
	if decision == "deny" {
		redirectAccessDenied(w, r, redirectURI, state)
		return
	}
	if decision != "allow" {
		redirectAccessDenied(w, r, redirectURI, state)
		return
	}

	username, signedIn := a.authedUserFromCookie(r)
	if !signedIn {
		query := a.authorizeQueryFromFields(consentData{
			ClientID:            clientID,
			RedirectURI:         redirectURI,
			CodeChallenge:       codeChallenge,
			CodeChallengeMethod: codeChallengeMethod,
			State:               state,
		})
		http.Redirect(w, r, a.spaHandoffURL(query, true), http.StatusFound)
		return
	}

	remember := r.FormValue("remember") == "1"
	data := consentData{
		ClientName:          clientName(client),
		ClientID:            clientID,
		RedirectURI:         redirectURI,
		CodeChallenge:       codeChallenge,
		CodeChallengeMethod: codeChallengeMethod,
		State:               state,
		Username:            username,
		Remember:            remember,
	}
	now := time.Now().UnixMilli()
	if err := db.UpsertOAuthGrant(a.DB, username, clientID, remember, now); err != nil {
		data.ErrorMsg = "That didn’t go through. Try again."
		a.renderConsent(w, r, data)
		return
	}
	code := randomHex(32)
	expiresAt := time.Now().Add(5 * time.Minute).UnixMilli()
	if err := db.SaveOAuthAuthCode(a.DB, code, clientID, redirectURI, codeChallenge, codeChallengeMethod, expiresAt, username); err != nil {
		data.ErrorMsg = "That didn’t go through. Try again."
		a.renderConsent(w, r, data)
		return
	}
	_ = db.TouchOAuthGrant(a.DB, username, clientID, now)
	redirectWithCode(w, r, redirectURI, code, state)
}

// GET /api/oauth/client — validated client details for the SPA handoff plate.
func (a *App) OAuthClientInfo(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	q := r.URL.Query()
	clientID := q.Get("client_id")
	redirectURI := q.Get("redirect_uri")
	if clientID == "" || redirectURI == "" {
		jsonErr(w, http.StatusBadRequest, "invalid_request")
		return
	}
	client, err := db.GetOAuthClient(a.DB, clientID)
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "server_error")
		return
	}
	if client == nil {
		jsonErr(w, http.StatusNotFound, "unknown_client")
		return
	}
	if !contains(client.RedirectURIs, redirectURI) {
		jsonErr(w, http.StatusBadRequest, "invalid_redirect_uri")
		return
	}
	jsonOK(w, map[string]string{
		"clientId":    client.ClientID,
		"name":        clientName(client),
		"redirectUri": redirectURI,
	})
}

// ─── Token endpoint ───────────────────────────────────────────────────────────

// GET /token — probe
func (a *App) TokenGET(w http.ResponseWriter, r *http.Request) {
	jsonOK(w, map[string]bool{"token_endpoint": true})
}

// POST /token
func (a *App) TokenPOST(w http.ResponseWriter, r *http.Request) {
	params, err := parseTokenBody(r)
	if err != nil {
		jsonErr(w, http.StatusBadRequest, "invalid_request")
		return
	}

	clientID, clientSecret := extractClientCreds(r, params)
	w.Header().Set("Cache-Control", "no-store")
	release, ok := a.reserveClientAuth(r)
	if !ok {
		tooManyAttempts(w)
		return
	}
	client, _ := db.GetOAuthClient(a.DB, clientID)
	if client == nil {
		jsonErr(w, http.StatusUnauthorized, "invalid_client")
		return
	}
	if !timingSafeEqual(sha256Hex(clientSecret), client.ClientSecretHash) {
		jsonErr(w, http.StatusUnauthorized, "invalid_client")
		return
	}
	release()

	switch params["grant_type"] {
	case "authorization_code":
		a.tokenAuthCode(w, params, client)
	case "refresh_token":
		a.tokenRefresh(w, params, client)
	default:
		jsonErr(w, http.StatusBadRequest, "unsupported_grant_type")
	}
}

func (a *App) tokenAuthCode(w http.ResponseWriter, params map[string]string, client *db.OAuthClient) {
	code := params["code"]
	redirectURI := params["redirect_uri"]
	codeVerifier := params["code_verifier"]
	if code == "" || redirectURI == "" || codeVerifier == "" {
		jsonErr(w, http.StatusBadRequest, "invalid_request")
		return
	}
	// RFC 7636 §4.1: verifier must be 43–128 unreserved characters.
	if len(codeVerifier) < 43 || len(codeVerifier) > 128 {
		jsonErr(w, http.StatusBadRequest, "invalid_request")
		return
	}
	record, _ := db.GetAndConsumeOAuthAuthCode(a.DB, code)
	if record == nil || record.ClientID != client.ClientID || record.ExpiresAt < time.Now().UnixMilli() {
		jsonErr(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	if record.RedirectURI != redirectURI {
		jsonErr(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	if sha256Base64URL(codeVerifier) != record.CodeChallenge {
		jsonErr(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	a.issueOAuthTokens(w, client, record.Username)
}

func (a *App) tokenRefresh(w http.ResponseWriter, params map[string]string, client *db.OAuthClient) {
	refreshToken := params["refresh_token"]
	if refreshToken == "" {
		jsonErr(w, http.StatusBadRequest, "invalid_request")
		return
	}
	record, err := db.GetAndRotateOAuthRefreshToken(a.DB, sha256Hex(refreshToken))
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "server_error")
		return
	}
	if record == nil || record.ClientID != client.ClientID {
		jsonErr(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	a.issueOAuthTokens(w, client, record.Username)
}

func (a *App) issueOAuthTokens(w http.ResponseWriter, client *db.OAuthClient, username string) {
	user, err := db.GetUser(a.DB, username)
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "server_error")
		return
	}
	if user == nil {
		jsonErr(w, http.StatusBadRequest, "invalid_grant")
		return
	}

	// Every OAuth access token (normal apps and MCP clients) lasts 15 minutes.
	const accessExpiry = 15 * time.Minute
	const accessSeconds = 900

	priv, kid := a.signingKey()
	accessToken, err := auth.SignOAuthAccessToken(priv, a.Cfg.JWTIssuer, username, client.Audience, user.IsAdmin, user.ID, accessExpiry, kid)
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "server_error")
		return
	}

	refreshTokenBytes := make([]byte, 32)
	if _, err := cryptoRandRead(refreshTokenBytes); err != nil {
		jsonErr(w, http.StatusInternalServerError, "server_error")
		return
	}
	refreshToken := encodeHex(refreshTokenBytes)
	refreshExpiry := time.Now().Add(365 * 24 * time.Hour).UnixMilli()
	if err := db.SaveOAuthRefreshToken(a.DB, sha256Hex(refreshToken), client.ClientID, refreshExpiry, username); err != nil {
		jsonErr(w, http.StatusInternalServerError, "server_error")
		return
	}
	_ = db.TouchOAuthGrant(a.DB, username, client.ClientID, time.Now().UnixMilli())

	jsonOK(w, map[string]any{
		"access_token":  accessToken,
		"token_type":    "bearer",
		"expires_in":    accessSeconds,
		"refresh_token": refreshToken,
	})
}

// ─── helpers ──────────────────────────────────────────────────────────────────

func parseTokenBody(r *http.Request) (map[string]string, error) {
	ct := r.Header.Get("Content-Type")
	params := make(map[string]string)
	if strings.Contains(ct, "application/json") {
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			return nil, err
		}
		return body, nil
	}
	if err := r.ParseForm(); err != nil {
		return nil, err
	}
	for k, v := range r.Form {
		if len(v) > 0 {
			params[k] = v[0]
		}
	}
	return params, nil
}

func extractClientCreds(r *http.Request, params map[string]string) (clientID, clientSecret string) {
	authHeader := r.Header.Get("Authorization")
	if strings.HasPrefix(authHeader, "Basic ") {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(authHeader, "Basic "))
		if err == nil {
			sep := strings.IndexByte(string(decoded), ':')
			if sep != -1 {
				return string(decoded[:sep]), string(decoded[sep+1:])
			}
		}
	}
	return params["client_id"], params["client_secret"]
}

func contains(slice []string, val string) bool {
	for _, s := range slice {
		if s == val {
			return true
		}
	}
	return false
}

func randomHex(n int) string {
	b := make([]byte, n)
	cryptoRandRead(b) //nolint:errcheck
	return encodeHex(b)
}
