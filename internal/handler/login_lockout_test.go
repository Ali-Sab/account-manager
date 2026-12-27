package handler

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"account-manager/internal/db"
)

// postLogin posts JSON {username, password} to /api/auth/login.
func postLogin(t *testing.T, router http.Handler, username, password string) *httptest.ResponseRecorder {
	t.Helper()
	return doRequest(t, router, http.MethodPost, "/api/auth/login",
		jsonBody(t, map[string]string{"username": username, "password": password}), nil, nil)
}

func wantLoginLocked(t *testing.T, step string, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("%s: want 429, got %d: %s", step, w.Code, w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("%s: Content-Type: want JSON, got %q", step, ct)
	}
	if ra := w.Header().Get("Retry-After"); ra == "" {
		t.Errorf("%s: Retry-After header missing", step)
	}
	var resp map[string]string
	decodeJSON(t, w.Body, &resp)
	if resp["error"] != loginLockoutMessage {
		t.Errorf("%s: error = %q, want %q", step, resp["error"], loginLockoutMessage)
	}
	if _, ok := resp["mfaToken"]; ok {
		t.Errorf("%s: locked response must not contain mfaToken", step)
	}
}

func lockAccount(t *testing.T, router http.Handler, username, wrongPassword string) {
	t.Helper()
	for i := 1; i <= loginLockoutMax; i++ {
		w := postLogin(t, router, username, wrongPassword)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("lockAccount %s wrong #%d: want 401, got %d: %s", username, i, w.Code, w.Body.String())
		}
	}
}

func countLockoutRows(t *testing.T, app *App) int {
	t.Helper()
	var n int
	if err := app.DB.QueryRow("SELECT COUNT(*) FROM login_lockouts").Scan(&n); err != nil {
		t.Fatalf("count login_lockouts: %v", err)
	}
	return n
}

// ─── Login lockout ────────────────────────────────────────────────────────────

func TestLoginLockout_LocksAfterFiveFailures(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, password, _ := seedAccount(t, app.DB)

	for i := 1; i <= loginLockoutMax; i++ {
		w := postLogin(t, router, username, "wrongpass")
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("wrong #%d: want 401, got %d: %s", i, w.Code, w.Body.String())
		}
		var resp map[string]string
		decodeJSON(t, w.Body, &resp)
		if resp["error"] != "Invalid credentials" {
			t.Errorf("wrong #%d: error = %q, want %q", i, resp["error"], "Invalid credentials")
		}
	}

	w := postLogin(t, router, username, password)
	wantLoginLocked(t, "correct password while locked", w)
	ra := w.Header().Get("Retry-After")
	secs, err := strconv.Atoi(ra)
	if err != nil {
		t.Errorf("Retry-After = %q, want an integer", ra)
	} else if maxSecs := int(loginLockoutDuration / time.Second); secs < 1 || secs > maxSecs {
		t.Errorf("Retry-After = %d, want 1..%d", secs, maxSecs)
	}

	w2 := postLogin(t, router, username, "wrongpass")
	wantLoginLocked(t, "wrong password while locked", w2)
}

func TestLoginLockout_UnknownUserSameResponse(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, password, _ := seedAccount(t, app.DB)

	for i := 1; i <= loginLockoutMax; i++ {
		w := postLogin(t, router, "nobody", "wrongpass")
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("unknown wrong #%d: want 401, got %d: %s", i, w.Code, w.Body.String())
		}
	}
	unknown := postLogin(t, router, "nobody", "wrongpass")
	wantLoginLocked(t, "unknown locked", unknown)

	// Locking an unknown name must not lock a real account.
	wantStatus(t, "alice not locked", postLogin(t, router, username, password), http.StatusOK)

	// A locked known account must produce the same status, headers and body.
	lockAccount(t, router, username, "wrongpass")
	known := postLogin(t, router, username, password)
	wantLoginLocked(t, "known locked", known)
	if unknown.Body.String() != known.Body.String() {
		t.Errorf("unknown body %q != known body %q", unknown.Body.String(), known.Body.String())
	}
	if unknown.Header().Get("Content-Type") != known.Header().Get("Content-Type") {
		t.Errorf("unknown Content-Type %q != known %q",
			unknown.Header().Get("Content-Type"), known.Header().Get("Content-Type"))
	}

	// A username outside the format rule is still tracked.
	for i := 1; i <= loginLockoutMax; i++ {
		w := postLogin(t, router, "bad name!", "wrongpass")
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("bad name! wrong #%d: want 401, got %d: %s", i, w.Code, w.Body.String())
		}
	}
	bad := postLogin(t, router, "bad name!", "wrongpass")
	wantLoginLocked(t, "bad name! locked", bad)
	if bad.Body.String() != known.Body.String() {
		t.Errorf("bad name! body %q != known body %q", bad.Body.String(), known.Body.String())
	}
	var n int
	if err := app.DB.QueryRow("SELECT COUNT(*) FROM login_lockouts WHERE username = 'bad name!'").Scan(&n); err != nil {
		t.Fatalf("count bad name! row: %v", err)
	}
	if n != 1 {
		t.Errorf("bad name! row count = %d, want 1", n)
	}
}

func TestLoginLockout_NonRegexUsernameLocks(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	// WebAuthn first-run admin shape: unvalidated name, password "password123".
	password, _ := seedUser(t, app.DB, "admin@example.com", "")

	for i := 1; i <= loginLockoutMax; i++ {
		w := postLogin(t, router, "admin@example.com", "wrongpass")
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("wrong #%d: want 401, got %d: %s", i, w.Code, w.Body.String())
		}
	}
	wantLoginLocked(t, "admin@example.com locked", postLogin(t, router, "admin@example.com", password))
}

func TestLoginLockout_LongUsernameHashedKey(t *testing.T) {
	wrong := "wrongpass"

	t.Run("129 bytes hashed and tracked", func(t *testing.T) {
		app := newTestApp(t)
		router := buildRouter(app)
		name := strings.Repeat("a", loginLockoutMaxKeyLen+1)

		for i := 1; i <= loginLockoutMax; i++ {
			wantStatus(t, "129-byte wrong", postLogin(t, router, name, wrong), http.StatusUnauthorized)
		}
		wantLoginLocked(t, "129-byte locked", postLogin(t, router, name, wrong))
		if n := countLockoutRows(t, app); n != 1 {
			t.Fatalf("lockout rows = %d, want 1", n)
		}
		sum := sha256.Sum256([]byte(name))
		wantKey := "sha256:" + hex.EncodeToString(sum[:])
		var stored string
		if err := app.DB.QueryRow("SELECT username FROM login_lockouts").Scan(&stored); err != nil {
			t.Fatalf("select lockout username: %v", err)
		}
		if stored != wantKey {
			t.Errorf("stored key = %q, want %q", stored, wantKey)
		}

		// Trim happens before hashing, so padded variants hit the same row.
		wantLoginLocked(t, "padded 129-byte locked", postLogin(t, router, " "+name+" ", wrong))
		if n := countLockoutRows(t, app); n != 1 {
			t.Errorf("lockout rows after padded login = %d, want 1", n)
		}
	})

	t.Run("128 bytes tracked raw", func(t *testing.T) {
		app := newTestApp(t)
		router := buildRouter(app)
		name := strings.Repeat("b", loginLockoutMaxKeyLen)

		for i := 1; i <= loginLockoutMax; i++ {
			wantStatus(t, "128-byte wrong", postLogin(t, router, name, wrong), http.StatusUnauthorized)
		}
		wantLoginLocked(t, "128-byte locked", postLogin(t, router, name, wrong))
		var stored string
		if err := app.DB.QueryRow("SELECT username FROM login_lockouts").Scan(&stored); err != nil {
			t.Fatalf("select lockout username: %v", err)
		}
		if stored != name {
			t.Errorf("stored key = %q, want raw 128-byte name", stored)
		}
	})

	t.Run("empty not tracked", func(t *testing.T) {
		app := newTestApp(t)
		router := buildRouter(app)
		for i := 1; i <= loginLockoutMax+1; i++ {
			wantStatus(t, "empty wrong", postLogin(t, router, "", wrong), http.StatusUnauthorized)
		}
		if n := countLockoutRows(t, app); n != 0 {
			t.Errorf("lockout rows = %d, want 0", n)
		}
	})
}

func TestLoginLockout_SuccessClearsCount(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, password, _ := seedAccount(t, app.DB)

	for i := 1; i <= loginLockoutMax-1; i++ {
		wantStatus(t, "wrong round 1", postLogin(t, router, username, "wrongpass"), http.StatusUnauthorized)
	}
	// This correct attempt is the loginLockoutMax-th reservation: it sets
	// locked_until, then the success path clears the row.
	w := postLogin(t, router, username, password)
	wantStatus(t, "correct round 1", w, http.StatusOK)
	var resp struct {
		MFAToken string `json:"mfaToken"`
	}
	decodeJSON(t, w.Body, &resp)
	if resp.MFAToken == "" {
		t.Fatal("expected mfaToken after cleared login")
	}
	if n := countLockoutRows(t, app); n != 0 {
		t.Errorf("lockout rows after success = %d, want 0", n)
	}

	// The count restarted: one wrong attempt is not refused.
	wantStatus(t, "wrong after clear", postLogin(t, router, username, "wrongpass"), http.StatusUnauthorized)
	for i := 1; i <= loginLockoutMax-2; i++ {
		wantStatus(t, "wrong round 2", postLogin(t, router, username, "wrongpass"), http.StatusUnauthorized)
	}
	w = postLogin(t, router, username, password)
	wantStatus(t, "correct round 2", w, http.StatusOK)
	var resp2 struct {
		MFAToken string `json:"mfaToken"`
	}
	decodeJSON(t, w.Body, &resp2)
	if resp2.MFAToken == "" {
		t.Error("expected mfaToken on second correct login")
	}

	// The mechanism is active after the clears: five more failures do lock.
	lockAccount(t, router, username, "wrongpass")
	wantLoginLocked(t, "locked after round 2", postLogin(t, router, username, password))
}

func TestLoginLockout_Expires(t *testing.T) {
	app := newTestApp(t)
	username, password, _ := seedAccount(t, app.DB)

	oldNow := time.Now().Add(-loginLockoutDuration - time.Hour).UnixMilli()
	wantExpiry := oldNow + loginLockoutDuration.Milliseconds()
	for i := 1; i <= loginLockoutMax; i++ {
		until, allowed, err := db.ReserveLoginAttempt(app.DB, username, oldNow,
			loginLockoutWindow.Milliseconds(), loginLockoutMax, loginLockoutDuration.Milliseconds())
		if err != nil {
			t.Fatalf("ReserveLoginAttempt #%d: %v", i, err)
		}
		if !allowed {
			t.Fatalf("ReserveLoginAttempt #%d allowed = false, want true", i)
		}
		if i == loginLockoutMax && until != wantExpiry {
			t.Fatalf("ReserveLoginAttempt #%d until = %d, want %d", i, until, wantExpiry)
		}
		if i < loginLockoutMax && until != 0 {
			t.Fatalf("ReserveLoginAttempt #%d until = %d, want 0", i, until)
		}
	}
	router := buildRouter(app)

	w := postLogin(t, router, username, password)
	wantStatus(t, "expired lock login", w, http.StatusOK)
	var resp struct {
		MFAToken string `json:"mfaToken"`
	}
	decodeJSON(t, w.Body, &resp)
	if resp.MFAToken == "" {
		t.Error("expected mfaToken")
	}
}

func TestLoginLockout_PerAccount(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	alice, alicePass, _ := seedAccount(t, app.DB)
	bobPass, _ := seedUser(t, app.DB, "bob", "")

	lockAccount(t, router, alice, "wrongpass")
	wantLoginLocked(t, "alice locked", postLogin(t, router, alice, alicePass))
	wantStatus(t, "bob unaffected", postLogin(t, router, "bob", bobPass), http.StatusOK)
}

func TestLoginLockout_TrimsUsername(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, password, _ := seedAccount(t, app.DB)

	lockAccount(t, router, " "+username+" ", "wrongpass")
	wantLoginLocked(t, "trimmed username locked", postLogin(t, router, username, password))
}

func TestLoginLockout_PasskeyRouteUnaffected(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	seedAccount(t, app.DB)
	cred := db.PasskeyCredential{
		CredentialID: "cred1", Username: "alice", PublicKey: "pk", DeviceName: "Test",
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if err := db.WritePasskeyCredential(app.DB, &cred); err != nil {
		t.Fatalf("WritePasskeyCredential: %v", err)
	}

	lockAccount(t, router, "alice", "wrongpass")
	now := time.Now().UnixMilli()
	until, err := db.LoginLockedUntil(app.DB, "alice", now)
	if err != nil {
		t.Fatalf("LoginLockedUntil: %v", err)
	}
	if until <= now {
		t.Fatalf("alice lock not in place: until=%d now=%d", until, now)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/webauthn/login/start", jsonBody(t, map[string]string{}))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	app.WebAuthnLoginStart(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("passkey login start: want 200, got %d: %s", w.Code, w.Body.String())
	}

	after := time.Now().UnixMilli()
	until2, err := db.LoginLockedUntil(app.DB, "alice", after)
	if err != nil {
		t.Fatalf("LoginLockedUntil after passkey: %v", err)
	}
	if until2 != until {
		t.Errorf("passkey start changed lock: until=%d, after=%d", until, until2)
	}
}

func TestLoginLockout_ResetPasswordClears(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, password, totpSecret := seedAccount(t, app.DB)

	lockAccount(t, router, username, "wrongpass")
	wantLoginLocked(t, "locked before reset", postLogin(t, router, username, password))

	saveResetToken(t, app, "lockresettoken", username)
	w := postReset(t, router, "lockresettoken", "newpassword1234", validTOTP(t, totpSecret))
	wantStatus(t, "reset while locked", w, http.StatusOK)

	wantStatus(t, "login after reset", postLogin(t, router, username, "newpassword1234"), http.StatusOK)
}

func TestLoginLockout_ChangePasswordClears(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, password, _ := seedAccount(t, app.DB)

	lockAccount(t, router, username, "wrongpass")
	wantLoginLocked(t, "locked before change", postLogin(t, router, username, password))

	token := seedAccessToken(t, app, username)
	w := doRequest(t, router, http.MethodPost, "/api/auth/change-password",
		jsonBody(t, map[string]string{"currentPassword": password, "newPassword": "newpassword1234"}),
		nil, map[string]string{"Authorization": "Bearer " + token})
	wantStatus(t, "change-password while locked", w, http.StatusOK)

	wantStatus(t, "login after change", postLogin(t, router, username, "newpassword1234"), http.StatusOK)
}

func TestLoginLockout_AccountDeleteRemovesRow(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	token := seedNonAdminUser(t, app, "alice")

	lockAccount(t, router, "alice", "wrongpass")
	wantLoginLocked(t, "locked before delete", postLogin(t, router, "alice", "pass123"))

	w := doRequest(t, router, http.MethodDelete, "/api/auth/account",
		jsonBody(t, map[string]string{"password": "pass123"}),
		nil, map[string]string{"Authorization": "Bearer " + token})
	wantStatus(t, "delete account", w, http.StatusOK)

	var n int
	if err := app.DB.QueryRow("SELECT COUNT(*) FROM login_lockouts WHERE username = 'alice'").Scan(&n); err != nil {
		t.Fatalf("count alice lockout rows: %v", err)
	}
	if n != 0 {
		t.Errorf("alice lockout rows = %d, want 0 after account delete", n)
	}
}

func TestLoginLockout_AdminDeleteUserRemovesRow(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	seedAccount(t, app.DB)
	seedUser(t, app.DB, "bob", "")

	lockAccount(t, router, "bob", "wrongpass")
	if n := countLockoutRows(t, app); n != 1 {
		t.Fatalf("lockout rows before admin delete = %d, want 1", n)
	}

	token := seedAccessToken(t, app, "alice")
	w := doRequest(t, router, http.MethodDelete, "/api/admin/users/bob",
		nil, nil, map[string]string{"Authorization": "Bearer " + token})
	wantStatus(t, "admin delete bob", w, http.StatusOK)

	var n int
	if err := app.DB.QueryRow("SELECT COUNT(*) FROM login_lockouts WHERE username = 'bob'").Scan(&n); err != nil {
		t.Fatalf("count bob lockout rows: %v", err)
	}
	if n != 0 {
		t.Errorf("bob lockout rows = %d, want 0 after admin delete", n)
	}
}

func TestLoginLockout_LongUsernameLogin(t *testing.T) {
	long := strings.Repeat("u", 140)

	t.Run("long username succeeds then locks", func(t *testing.T) {
		app := newTestApp(t)
		router := buildRouter(app)
		password, _ := seedUser(t, app.DB, long, "")

		w := postLogin(t, router, long, password)
		wantStatus(t, "long username correct login", w, http.StatusOK)
		var resp struct {
			MFAToken string `json:"mfaToken"`
		}
		decodeJSON(t, w.Body, &resp)
		if resp.MFAToken == "" {
			t.Fatal("expected mfaToken for long username login")
		}

		lockAccount(t, router, long, "wrongpass")
		wantLoginLocked(t, "long username locked", postLogin(t, router, long, password))
		if n := countLockoutRows(t, app); n != 1 {
			t.Errorf("lockout rows = %d, want 1", n)
		}
		sum := sha256.Sum256([]byte(long))
		wantKey := "sha256:" + hex.EncodeToString(sum[:])
		var stored string
		if err := app.DB.QueryRow("SELECT username FROM login_lockouts").Scan(&stored); err != nil {
			t.Fatalf("select lockout username: %v", err)
		}
		if stored != wantKey {
			t.Errorf("stored key = %q, want %q", stored, wantKey)
		}
	})

	t.Run("padded username finds trimmed user", func(t *testing.T) {
		app := newTestApp(t)
		router := buildRouter(app)
		seedAccount(t, app.DB)

		w := postLogin(t, router, " alice ", "password123")
		wantStatus(t, "padded username correct login", w, http.StatusOK)
		var resp struct {
			MFAToken string `json:"mfaToken"`
		}
		decodeJSON(t, w.Body, &resp)
		if resp.MFAToken == "" {
			t.Fatal("expected mfaToken for padded username login")
		}
	})
}

func TestLoginLockout_ReserveErrorReturns500(t *testing.T) {
	app := newTestApp(t)
	router := buildRouter(app)
	username, password, _ := seedAccount(t, app.DB)

	if _, err := app.DB.Exec("DROP TABLE login_lockouts"); err != nil {
		t.Fatalf("drop login_lockouts: %v", err)
	}

	w := postLogin(t, router, username, password)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("want 500, got %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]string
	decodeJSON(t, w.Body, &resp)
	if resp["error"] != "Login failed" {
		t.Errorf("error = %q, want %q", resp["error"], "Login failed")
	}
	if _, ok := resp["mfaToken"]; ok {
		t.Errorf("500 response must not contain mfaToken: %s", w.Body.String())
	}
}

func TestLoginLockout_ConcurrentFailures(t *testing.T) {
	app := newTestApp(t)
	useFileDB(t, app)
	_, password, _ := seedAccount(t, app.DB)
	router := buildRouter(app)

	const n = 20
	reqs := make([]*http.Request, n)
	for i := range reqs {
		reqs[i] = httptest.NewRequest(http.MethodPost, "/api/auth/login",
			jsonBody(t, map[string]string{"username": "alice", "password": "wrongpass"}))
		reqs[i].Header.Set("Content-Type", "application/json")
	}
	counts := concurrentStatuses(n, func(i int) int {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, reqs[i])
		return w.Code
	})

	total := 0
	for code, c := range counts {
		if code != http.StatusUnauthorized && code != http.StatusTooManyRequests {
			t.Errorf("unexpected status %d (x%d)", code, c)
		}
		total += c
	}
	if total != n {
		t.Fatalf("counted %d responses, want %d", total, n)
	}
	if got := counts[http.StatusUnauthorized]; got != loginLockoutMax {
		t.Errorf("401 count = %d, want %d", got, loginLockoutMax)
	}
	if got := counts[http.StatusTooManyRequests]; got != n-loginLockoutMax {
		t.Errorf("429 count = %d, want %d", got, n-loginLockoutMax)
	}

	now := time.Now().UnixMilli()
	wantLoginLocked(t, "correct password after burst", postLogin(t, router, "alice", password))

	var failCount int
	var lockedUntil int64
	if err := app.DB.QueryRow("SELECT fail_count, locked_until FROM login_lockouts WHERE username = 'alice'").Scan(&failCount, &lockedUntil); err != nil {
		t.Fatalf("query alice lockout row: %v", err)
	}
	if failCount != loginLockoutMax {
		t.Errorf("fail_count = %d, want %d", failCount, loginLockoutMax)
	}
	if lockedUntil <= now {
		t.Errorf("locked_until = %d, want > %d", lockedUntil, now)
	}
}
