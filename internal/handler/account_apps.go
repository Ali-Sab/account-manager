package handler

import (
	"net/http"
	"time"

	"account-manager/internal/db"

	"github.com/go-chi/chi/v5"
)

func rfc3339Millis(ms int64) string {
	return time.UnixMilli(ms).UTC().Format(time.RFC3339)
}

// GET /api/account/apps (requireAuth)
func (a *App) AccountAppsList(w http.ResponseWriter, r *http.Request) {
	username := usernameFromContext(r)
	grants, err := db.ListOAuthGrantsByUser(a.DB, username)
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "Failed to load connected apps")
		return
	}
	type appView struct {
		ClientID    string  `json:"clientId"`
		Name        string  `json:"name"`
		RedirectURI string  `json:"redirectUri"`
		GrantedAt   string  `json:"grantedAt"`
		LastUsedAt  *string `json:"lastUsedAt"`
		Remember    bool    `json:"remember"`
	}
	apps := make([]appView, 0, len(grants))
	for _, g := range grants {
		var last *string
		if g.LastUsedAt != nil {
			s := rfc3339Millis(*g.LastUsedAt)
			last = &s
		}
		name := g.Name
		if name == "" {
			name = g.ClientID
		}
		apps = append(apps, appView{
			ClientID:    g.ClientID,
			Name:        name,
			RedirectURI: g.RedirectURI,
			GrantedAt:   rfc3339Millis(g.GrantedAt),
			LastUsedAt:  last,
			Remember:    g.Remember,
		})
	}
	jsonOK(w, map[string]any{"apps": apps})
}

// DELETE /api/account/apps/{clientId} (requireAuth + csrfProtect)
func (a *App) AccountAppsRevoke(w http.ResponseWriter, r *http.Request) {
	username := usernameFromContext(r)
	clientID := chi.URLParam(r, "clientId")
	if err := db.DeleteOAuthGrantAndTokens(a.DB, username, clientID); err != nil {
		jsonErr(w, http.StatusInternalServerError, "Failed to revoke access")
		return
	}
	jsonOK(w, map[string]bool{"ok": true})
}
