package handler

import (
	"crypto/rsa"
	"database/sql"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"account-manager/internal/auth"
	"account-manager/internal/config"
	"account-manager/internal/keys"
	"account-manager/internal/middleware"
)

var (
	usernameRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,32}$`)
	emailRe    = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)
)

// validUsername returns an error message if the username is invalid, empty string otherwise.
func validUsername(u string) string {
	u = strings.TrimSpace(u)
	if u == "" {
		return "Username required"
	}
	if !usernameRe.MatchString(u) {
		return "Username may only contain letters, numbers, underscores, and hyphens (max 32 chars)"
	}
	return ""
}

// validEmail returns an error message if a non-empty email has an invalid format.
func validEmail(e string) string {
	e = strings.TrimSpace(e)
	if e == "" {
		return "" // email is optional everywhere it's used
	}
	if !emailRe.MatchString(e) {
		return "Invalid email address"
	}
	return ""
}

// App holds shared dependencies injected into all handlers.
type App struct {
	DB   *sql.DB
	Keys *keys.KeyPair
	Cfg  *config.Config
	// Limits is optional; nil turns the in-handler limits off.
	Limits *Limits

	keyMu sync.Mutex
}

// currentKeys reloads the key files when rotate-keys changed them on disk, so
// the running server picks up a rotation without a restart.
func (a *App) currentKeys() *keys.KeyPair {
	a.keyMu.Lock()
	defer a.keyMu.Unlock()
	if fresh, changed := a.Keys.ReloadIfChanged(); changed {
		a.Keys = fresh
	}
	return a.Keys
}

// helpers

func (a *App) privateKey() *rsa.PrivateKey { return a.currentKeys().Private }
func (a *App) publicKey() *rsa.PublicKey   { return a.currentKeys().Public }

// signingKey returns the active private key and its kid from one snapshot.
func (a *App) signingKey() (*rsa.PrivateKey, string) {
	kp := a.currentKeys()
	return kp.Private, kp.ActiveKID()
}

func (a *App) activeKID() string { return a.currentKeys().ActiveKID() }

// VerificationKeys returns the active and retired public keys for JWT checks.
func (a *App) VerificationKeys() []auth.VerificationKey {
	pubs := a.currentKeys().PublicKeys()
	out := make([]auth.VerificationKey, 0, len(pubs))
	for _, p := range pubs {
		out = append(out, auth.VerificationKey{KID: p.KID, Public: p.Key})
	}
	return out
}

const accessTokenTTL = 15 * time.Minute

func usernameFromContext(r *http.Request) string {
	claims, _ := r.Context().Value(middleware.ClaimsKey).(*auth.Claims)
	if claims == nil {
		return ""
	}
	return claims.Subject
}

func jsonOK(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v) //nolint:errcheck
}

func jsonErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg}) //nolint:errcheck
}
