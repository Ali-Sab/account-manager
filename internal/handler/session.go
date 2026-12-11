package handler

import (
	"log"
	"net/http"

	"account-manager/internal/db"
)

// SessionCheckPath is the route of the session check for local services.
const SessionCheckPath = "/api/internal/session"

// SessionCheck tells a local service whether the browser session in the request belongs to the admin. GET /api/internal/session
//
//	200 {"admin":true}  admin | 403 {"error":...} signed in, not admin | 401 {"error":...} no valid session | 500 {"error":...} cannot tell
func (a *App) SessionCheck(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	c, err := r.Cookie("refreshToken")
	if err != nil || c.Value == "" {
		jsonErr(w, http.StatusUnauthorized, "Not signed in")
		return
	}
	isAdmin, found, err := db.SessionAdmin(a.DB, c.Value)
	if err != nil {
		log.Printf("session check: %v", err)
		jsonErr(w, http.StatusInternalServerError, "Session check failed")
		return
	}
	if !found {
		jsonErr(w, http.StatusUnauthorized, "Not signed in")
		return
	}
	if !isAdmin {
		jsonErr(w, http.StatusForbidden, "Admin access required")
		return
	}
	jsonOK(w, map[string]bool{"admin": true})
}
