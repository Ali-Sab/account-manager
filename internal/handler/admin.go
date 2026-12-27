package handler

import (
	"encoding/json"
	"log"
	"net/http"
	"time"

	"account-manager/internal/auth"
	"account-manager/internal/db"
	"account-manager/internal/killswitch"

	"github.com/go-chi/chi/v5"
)

// AdminOnly is a middleware that requires the authenticated user to be an admin.
func (a *App) AdminOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		username := usernameFromContext(r)
		user, _ := db.GetUser(a.DB, username)
		if user == nil || !user.IsAdmin {
			jsonErr(w, http.StatusForbidden, "Admin access required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// GET /api/auth/me  (requireAuth)
func (a *App) Me(w http.ResponseWriter, r *http.Request) {
	username := usernameFromContext(r)
	user, _ := db.GetUser(a.DB, username)
	if user == nil {
		jsonErr(w, http.StatusNotFound, "User not found")
		return
	}
	jsonOK(w, map[string]any{
		"username": user.Username,
		"email":    user.Email,
		"isAdmin":  user.IsAdmin,
	})
}

// GET /api/admin/users  (requireAuth + AdminOnly)
func (a *App) AdminListUsers(w http.ResponseWriter, r *http.Request) {
	users, _ := db.ListUsers(a.DB)
	type view struct {
		Username  string `json:"username"`
		Email     string `json:"email"`
		IsAdmin   bool   `json:"isAdmin"`
		CreatedAt int64  `json:"createdAt"`
	}
	out := make([]view, 0, len(users))
	for _, u := range users {
		out = append(out, view{Username: u.Username, Email: u.Email, IsAdmin: u.IsAdmin, CreatedAt: u.CreatedAt})
	}
	jsonOK(w, out)
}

// DELETE /api/admin/users/:username  (requireAuth + AdminOnly)
func (a *App) AdminDeleteUser(w http.ResponseWriter, r *http.Request) {
	target := chi.URLParam(r, "username")
	actor := usernameFromContext(r)
	if target == actor {
		jsonErr(w, http.StatusBadRequest, "Cannot delete your own account")
		return
	}
	if err := a.revokeCloudBackup(target, reasonAccountDeleted); err != nil {
		jsonErr(w, http.StatusInternalServerError, "Failed to delete user")
		return
	}
	if err := db.DeleteUser(a.DB, target); err != nil {
		jsonErr(w, http.StatusInternalServerError, "Failed to delete user")
		return
	}
	_ = db.DeleteRefreshTokensByUser(a.DB, target)
	_ = db.DeleteAllPasskeysByUser(a.DB, target)
	if err := db.DeleteOAuthRefreshTokensByUser(a.DB, target); err != nil {
		log.Printf("warn: second-pass oauth refresh token delete for %s: %v", target, err)
	}
	if err := db.DeleteOAuthAuthCodesByUser(a.DB, target); err != nil {
		log.Printf("warn: second-pass oauth auth code delete for %s: %v", target, err)
	}
	if err := db.DeleteOAuthGrantsByUser(a.DB, target); err != nil {
		log.Printf("warn: oauth grant delete for %s: %v", target, err)
	}
	_ = db.DeletePasswordResetTokensByUser(a.DB, target)
	_ = db.DeleteEmailVerificationsByUser(a.DB, target)
	_ = db.ClearLoginLockout(a.DB, loginLockoutKey(target))
	jsonOK(w, map[string]bool{"ok": true})
}

// POST /api/admin/rotate-signing-key  (requireAuth + AdminOnly + CSRF)
// The global sign-out (kill switch): confirms the admin's password, rotates the
// signing key ring (dropping the old key), and clears every browser session,
// OAuth refresh token, auth code and OAuth grant. The caller is signed out too.
func (a *App) AdminRotateSigningKey(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		jsonErr(w, http.StatusBadRequest, "Invalid request")
		return
	}
	username := usernameFromContext(r)
	release, ok := a.reserveRotateKey(username)
	if !ok {
		tooManyAttempts(w)
		return
	}
	if body.Password == "" {
		jsonErr(w, http.StatusBadRequest, "Enter your password to confirm.")
		return
	}
	user, _ := db.GetUser(a.DB, username)
	if user == nil {
		jsonErr(w, http.StatusNotFound, "User not found")
		return
	}
	if !auth.VerifyPassword(body.Password, user.Salt, user.Hash) {
		jsonErr(w, http.StatusUnauthorized, "Incorrect password. Check it and try again.")
		return
	}
	release()

	// Collect back-channel targets before the clear removes every token.
	type notice struct {
		username string
		uris     []string
	}
	var notices []notice
	if users, err := db.ListUsers(a.DB); err != nil {
		log.Printf("warn: global sign-out: list users: %v", err)
	} else {
		for _, u := range users {
			uris, err := db.GetBackchannelLogoutURIsForUser(a.DB, u.Username)
			if err != nil {
				log.Printf("warn: global sign-out: back-channel lookup %s: %v", u.Username, err)
				continue
			}
			if len(uris) > 0 {
				notices = append(notices, notice{username: u.Username, uris: uris})
			}
		}
	}

	kp, res, err := killswitch.Rotate(a.DB, a.Cfg.DataDir, false)
	if err != nil {
		log.Printf("emergency sign-out failed for admin %s: %v", username, err)
		jsonErr(w, http.StatusInternalServerError, "Failed to rotate signing key")
		return
	}
	a.keyMu.Lock()
	if kp != nil {
		a.Keys = kp
	}
	a.keyMu.Unlock()

	// Best effort: a notify error must not fail the kill switch.
	for _, n := range notices {
		a.fireBackchannelLogout(n.username, reasonGlobalSignout, n.uris)
	}

	http.SetCookie(w, &http.Cookie{
		Name: "refreshToken", Value: "", Path: "/", MaxAge: -1, Expires: time.Unix(0, 0),
	})
	w.Header().Set("Cache-Control", "no-store")
	log.Printf("audit: admin %s ran emergency sign-out: rotated signing key to kid %s, cleared %d session(s), %d OAuth refresh token(s), %d auth code(s), %d OAuth grant(s)",
		username, res.KID, res.Sessions, res.OAuthRefresh, res.AuthCodes, res.Grants)
	jsonOK(w, map[string]bool{"ok": true})
}

// POST /api/admin/invite  (requireAuth + AdminOnly)
func (a *App) AdminCreateInvite(w http.ResponseWriter, r *http.Request) {
	actor := usernameFromContext(r)
	token := randomHex(32)
	inviteURL, err := publicLink(a.Cfg.JWTIssuer, "invite", token)
	if err != nil {
		log.Printf("invite link: %v", err)
		jsonErr(w, http.StatusInternalServerError, "Failed to create invite")
		return
	}
	if err := db.CreatePendingInvite(a.DB, token, actor); err != nil {
		jsonErr(w, http.StatusInternalServerError, "Failed to create invite")
		return
	}
	jsonOK(w, map[string]string{"token": token, "url": inviteURL})
}
