package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"account-manager/internal/db"
)

const sessionPath = SessionCheckPath

func sessionCookie(v string) []*http.Cookie {
	return []*http.Cookie{{Name: "refreshToken", Value: v}}
}

func liveExpiry() int64 { return time.Now().Add(time.Hour).UnixMilli() }

func getSession(t *testing.T, app *App, path string, cookies []*http.Cookie, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	return doRequest(t, buildRouter(app), http.MethodGet, path, nil, cookies, headers)
}

// seedSession stores a live token for username and returns it.
func seedSession(t *testing.T, app *App, username, token string) string {
	t.Helper()
	if err := db.SaveRefreshToken(app.DB, token, liveExpiry(), username); err != nil {
		t.Fatalf("SaveRefreshToken: %v", err)
	}
	return token
}

func wantSessionStatus(t *testing.T, w *httptest.ResponseRecorder, want int) {
	t.Helper()
	if w.Code != want {
		t.Fatalf("status: want %d, got %d (body %q)", want, w.Code, w.Body.String())
	}
}

func TestSessionCheck_AdminLiveToken(t *testing.T) {
	app := newTestApp(t)
	user, _, _ := seedAccount(t, app.DB)
	tok := seedSession(t, app, user, "live-admin-token")

	w := getSession(t, app, sessionPath, sessionCookie(tok), nil)
	wantSessionStatus(t, w, http.StatusOK)

	var body map[string]any
	decodeJSON(t, w.Body, &body)
	if len(body) != 1 || body["admin"] != true {
		t.Fatalf(`body: want {"admin":true}, got %v`, body)
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control: want no-store, got %q", got)
	}
	if sc := w.Header().Values("Set-Cookie"); len(sc) != 0 {
		t.Errorf("Set-Cookie must not be set, got %v", sc)
	}
}

func TestSessionCheck_NonAdmin403(t *testing.T) {
	app := newTestApp(t)
	if err := db.CreateUser(app.DB, &db.User{Username: "bob", Hash: "h", Salt: "s", TotpSecret: "t", IsAdmin: false, CreatedAt: 1}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	tok := seedSession(t, app, "bob", "bob-token")

	w := getSession(t, app, sessionPath, sessionCookie(tok), nil)
	wantSessionStatus(t, w, http.StatusForbidden)
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control: want no-store, got %q", got)
	}
	if strings.Contains(w.Body.String(), `"admin":true`) {
		t.Errorf("403 body must not say admin: %q", w.Body.String())
	}
}

func TestSessionCheck_NoValidSession401(t *testing.T) {
	app := newTestApp(t)
	seedAccount(t, app.DB)
	cases := map[string][]*http.Cookie{
		"no cookie":      nil,
		"empty cookie":   sessionCookie(""),
		"unknown cookie": sessionCookie("no-such-token"),
		"other cookie":   {{Name: "session", Value: "x"}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			w := getSession(t, app, sessionPath, c, nil)
			wantSessionStatus(t, w, http.StatusUnauthorized)
			if got := w.Header().Get("Cache-Control"); got != "no-store" {
				t.Errorf("Cache-Control: want no-store, got %q", got)
			}
		})
	}
}

func TestSessionCheck_Expired401(t *testing.T) {
	app := newTestApp(t)
	user, _, _ := seedAccount(t, app.DB)
	if err := db.SaveRefreshToken(app.DB, "old-token", time.Now().Add(-time.Minute).UnixMilli(), user); err != nil {
		t.Fatal(err)
	}
	wantSessionStatus(t, getSession(t, app, sessionPath, sessionCookie("old-token"), nil), http.StatusUnauthorized)
}

func TestSessionCheck_RevokedToken401(t *testing.T) {
	app := newTestApp(t)
	user, _, _ := seedAccount(t, app.DB)
	tok := seedSession(t, app, user, "revoke-me")
	wantSessionStatus(t, getSession(t, app, sessionPath, sessionCookie(tok), nil), http.StatusOK)

	if err := db.RevokeRefreshToken(app.DB, tok); err != nil {
		t.Fatal(err)
	}
	wantSessionStatus(t, getSession(t, app, sessionPath, sessionCookie(tok), nil), http.StatusUnauthorized)
}

func TestSessionCheck_AllTokensDeleted401(t *testing.T) {
	app := newTestApp(t)
	user, _, _ := seedAccount(t, app.DB)
	tok := seedSession(t, app, user, "bulk-delete-me")
	wantSessionStatus(t, getSession(t, app, sessionPath, sessionCookie(tok), nil), http.StatusOK)

	if err := db.DeleteRefreshTokensByUser(app.DB, user); err != nil {
		t.Fatal(err)
	}
	wantSessionStatus(t, getSession(t, app, sessionPath, sessionCookie(tok), nil), http.StatusUnauthorized)
}

func TestSessionCheck_UserDeletedTokenRowLeft401(t *testing.T) {
	app := newTestApp(t)
	user, _, _ := seedAccount(t, app.DB)
	tok := seedSession(t, app, user, "orphan-token")
	if _, err := app.DB.Exec("DELETE FROM users WHERE username = ?", user); err != nil {
		t.Fatal(err)
	}
	// The token row must still exist, so the answer comes from the missing account.
	var n int
	if err := app.DB.QueryRow("SELECT COUNT(*) FROM refresh_tokens WHERE token = ?", tok).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Skipf("token row was removed with the user (%d rows); case does not apply", n)
	}
	wantSessionStatus(t, getSession(t, app, sessionPath, sessionCookie(tok), nil), http.StatusUnauthorized)
}

func TestSessionCheck_AdminFlagClearedGives403(t *testing.T) {
	app := newTestApp(t)
	user, _, _ := seedAccount(t, app.DB)
	tok := seedSession(t, app, user, "demote-me")
	wantSessionStatus(t, getSession(t, app, sessionPath, sessionCookie(tok), nil), http.StatusOK)

	if _, err := app.DB.Exec("UPDATE users SET is_admin = 0 WHERE username = ?", user); err != nil {
		t.Fatal(err)
	}
	wantSessionStatus(t, getSession(t, app, sessionPath, sessionCookie(tok), nil), http.StatusForbidden)
}

func TestSessionCheck_TokenOutsideCookieIgnored(t *testing.T) {
	app := newTestApp(t)
	user, _, _ := seedAccount(t, app.DB)
	tok := seedSession(t, app, user, "cookie-only-token")

	t.Run("bearer header", func(t *testing.T) {
		w := getSession(t, app, sessionPath, nil, map[string]string{"Authorization": "Bearer " + tok})
		wantSessionStatus(t, w, http.StatusUnauthorized)
	})
	t.Run("query string", func(t *testing.T) {
		wantSessionStatus(t, getSession(t, app, sessionPath+"?refreshToken="+tok, nil, nil), http.StatusUnauthorized)
	})
	t.Run("access token as bearer", func(t *testing.T) {
		w := getSession(t, app, sessionPath, nil, map[string]string{"Authorization": "Bearer " + seedAccessToken(t, app, user)})
		wantSessionStatus(t, w, http.StatusUnauthorized)
	})
}

func TestSessionCheck_ClosedDB500(t *testing.T) {
	app := newTestApp(t)
	user, _, _ := seedAccount(t, app.DB)
	tok := seedSession(t, app, user, "db-closed-token")
	app.DB.Close()

	w := getSession(t, app, sessionPath, sessionCookie(tok), nil)
	wantSessionStatus(t, w, http.StatusInternalServerError)
	if strings.Contains(w.Body.String(), tok) {
		t.Errorf("500 body must not contain the token: %q", w.Body.String())
	}
}

func TestSessionCheck_TokenRowUnchanged(t *testing.T) {
	app := newTestApp(t)
	user, _, _ := seedAccount(t, app.DB)
	exp := liveExpiry()
	if err := db.SaveRefreshToken(app.DB, "keep-token", exp, user); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		wantSessionStatus(t, getSession(t, app, sessionPath, sessionCookie("keep-token"), nil), http.StatusOK)
	}
	var gotExp int64
	var gotUser string
	var n int
	if err := app.DB.QueryRow("SELECT COUNT(*) FROM refresh_tokens").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if err := app.DB.QueryRow("SELECT expires_at, username FROM refresh_tokens WHERE token = ?", "keep-token").Scan(&gotExp, &gotUser); err != nil {
		t.Fatalf("token row missing after check: %v", err)
	}
	if n != 1 || gotExp != exp || gotUser != user {
		t.Errorf("token row changed: rows=%d exp=%d (want %d) user=%q", n, gotExp, exp, gotUser)
	}
}
