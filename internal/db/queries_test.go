package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func openTestDB(t *testing.T) *sql.DB {
	t.Helper()
	sqlDB, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open in-memory DB: %v", err)
	}
	t.Cleanup(func() { sqlDB.Close() })
	return sqlDB
}

// ─── Refresh tokens ───────────────────────────────────────────────────────────

func TestRefreshToken_SaveValidRevoke(t *testing.T) {
	db := openTestDB(t)
	future := time.Now().Add(time.Hour).UnixMilli()

	if err := SaveRefreshToken(db, "tok1", future, "alice"); err != nil {
		t.Fatalf("SaveRefreshToken: %v", err)
	}

	_, ok := ValidateRefreshToken(db, "tok1")
	if !ok {
		t.Error("expected valid token")
	}

	if err := RevokeRefreshToken(db, "tok1"); err != nil {
		t.Fatalf("RevokeRefreshToken: %v", err)
	}
	_, ok = ValidateRefreshToken(db, "tok1")
	if ok {
		t.Error("revoked token still valid")
	}
}

func TestRefreshToken_Expired(t *testing.T) {
	db := openTestDB(t)
	past := time.Now().Add(-time.Hour).UnixMilli()
	SaveRefreshToken(db, "expired", past, "alice") //nolint:errcheck
	_, ok := ValidateRefreshToken(db, "expired")
	if ok {
		t.Error("expired token should not be valid")
	}
}

func TestRefreshToken_DeleteAll(t *testing.T) {
	db := openTestDB(t)
	future := time.Now().Add(time.Hour).UnixMilli()
	SaveRefreshToken(db, "t1", future, "alice") //nolint:errcheck
	SaveRefreshToken(db, "t2", future, "alice") //nolint:errcheck
	DeleteAllRefreshTokens(db)                  //nolint:errcheck
	for _, tok := range []string{"t1", "t2"} {
		_, ok := ValidateRefreshToken(db, tok)
		if ok {
			t.Errorf("token %s should be deleted", tok)
		}
	}
}

// ─── Passkey credentials ──────────────────────────────────────────────────────

func TestPasskeyCredential_CRUD(t *testing.T) {
	db := openTestDB(t)
	all, _ := ReadPasskeyCredentials(db)
	if len(all) != 0 {
		t.Fatal("expected no passkeys on fresh DB")
	}

	p := &PasskeyCredential{
		CredentialID: "cred1",
		PublicKey:    "pubkeybase64",
		Counter:      0,
		DeviceName:   "MacBook",
		CreatedAt:    "2024-01-01T00:00:00Z",
	}
	if err := WritePasskeyCredential(db, p); err != nil {
		t.Fatalf("WritePasskeyCredential: %v", err)
	}

	all, _ = ReadPasskeyCredentials(db)
	if len(all) != 1 {
		t.Fatalf("expected 1 passkey, got %d", len(all))
	}
	if all[0].CredentialID != "cred1" {
		t.Errorf("credential ID mismatch")
	}

	// Update counter.
	p.Counter = 5
	WritePasskeyCredential(db, p) //nolint:errcheck
	all, _ = ReadPasskeyCredentials(db)
	if all[0].Counter != 5 {
		t.Errorf("expected counter 5, got %d", all[0].Counter)
	}

	// Delete.
	DeletePasskeyCredential(db, "cred1") //nolint:errcheck
	all, _ = ReadPasskeyCredentials(db)
	if len(all) != 0 {
		t.Errorf("expected 0 passkeys after delete, got %d", len(all))
	}
}

// ─── OAuth auth codes ─────────────────────────────────────────────────────────

func TestOAuthAuthCode_SaveConsume(t *testing.T) {
	db := openTestDB(t)
	expires := time.Now().Add(5 * time.Minute).UnixMilli()
	SaveOAuthAuthCode(db, "code1", "client1", "https://example.com/cb", "challenge", "S256", expires, "alice") //nolint:errcheck

	record, err := GetAndConsumeOAuthAuthCode(db, "code1")
	if err != nil || record == nil {
		t.Fatalf("GetAndConsumeOAuthAuthCode: %v %v", record, err)
	}
	if record.ClientID != "client1" {
		t.Errorf("expected client1, got %s", record.ClientID)
	}

	// Second consume should return nil (single-use).
	record2, _ := GetAndConsumeOAuthAuthCode(db, "code1")
	if record2 != nil {
		t.Error("code should be consumed and return nil on second call")
	}
}

func TestOAuthAuthCode_NotFound(t *testing.T) {
	db := openTestDB(t)
	record, err := GetAndConsumeOAuthAuthCode(db, "nonexistent")
	if err != nil || record != nil {
		t.Errorf("expected nil record for unknown code, got %v %v", record, err)
	}
}

// ─── OAuth refresh tokens ─────────────────────────────────────────────────────

func TestOAuthRefreshToken_Rotation(t *testing.T) {
	db := openTestDB(t)
	expires := time.Now().Add(time.Hour).UnixMilli()
	SaveOAuthRefreshToken(db, "hash1", "client1", expires, "alice") //nolint:errcheck

	record, err := GetAndRotateOAuthRefreshToken(db, "hash1")
	if err != nil || record == nil {
		t.Fatalf("GetAndRotateOAuthRefreshToken: %v %v", record, err)
	}
	if record.ClientID != "client1" {
		t.Errorf("expected client1, got %s", record.ClientID)
	}

	// After rotation the old hash should be gone.
	record2, _ := GetAndRotateOAuthRefreshToken(db, "hash1")
	if record2 != nil {
		t.Error("old token hash should be deleted after rotation")
	}
}

func TestOAuthRefreshToken_Expired(t *testing.T) {
	db := openTestDB(t)
	past := time.Now().Add(-time.Hour).UnixMilli()
	SaveOAuthRefreshToken(db, "oldhash", "client1", past, "alice") //nolint:errcheck
	record, _ := GetAndRotateOAuthRefreshToken(db, "oldhash")
	if record != nil {
		t.Error("expired token should not be returned")
	}
}

// ─── OAuth clients ────────────────────────────────────────────────────────────

func TestOAuthClient_UpsertGet(t *testing.T) {
	db := openTestDB(t)
	c := &OAuthClient{
		ClientID:         "test-client",
		ClientSecretHash: "secrethash",
		RedirectURIs:     []string{"https://example.com/cb"},
		Name:             "Test",
		Audience:         "mcp",
	}
	if err := UpsertOAuthClient(db, c); err != nil {
		t.Fatalf("UpsertOAuthClient: %v", err)
	}

	got, err := GetOAuthClient(db, "test-client")
	if err != nil || got == nil {
		t.Fatalf("GetOAuthClient: %v %v", got, err)
	}
	if got.ClientSecretHash != "secrethash" {
		t.Errorf("secret hash mismatch")
	}
	if len(got.RedirectURIs) != 1 || got.RedirectURIs[0] != "https://example.com/cb" {
		t.Errorf("redirect URIs mismatch: %v", got.RedirectURIs)
	}
}

func TestOAuthClient_NotFound(t *testing.T) {
	db := openTestDB(t)
	got, err := GetOAuthClient(db, "nonexistent")
	if err != nil || got != nil {
		t.Errorf("expected nil for unknown client, got %v %v", got, err)
	}
}

// ─── WebAuthn challenge ───────────────────────────────────────────────────────

func TestWebAuthnChallenge_WriteReadClear(t *testing.T) {
	db := openTestDB(t)

	c, _ := ReadWebAuthnChallenge(db)
	if c != nil {
		t.Fatal("expected nil on fresh DB")
	}

	WriteWebAuthnChallenge(db, &WebAuthnChallenge{Challenge: "abc", CreatedAt: 12345}) //nolint:errcheck
	c, _ = ReadWebAuthnChallenge(db)
	if c == nil || c.Challenge != "abc" {
		t.Errorf("challenge mismatch: %v", c)
	}

	WriteWebAuthnChallenge(db, nil) //nolint:errcheck
	c, _ = ReadWebAuthnChallenge(db)
	if c != nil {
		t.Error("expected nil after clear")
	}
}

// ─── OAuth revocation ─────────────────────────────────────────────────────────

func countOAuthAuthCodes(t *testing.T, db *sql.DB, username, clientID string) int {
	t.Helper()
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM oauth_auth_codes WHERE username = ? AND client_id = ?", username, clientID).Scan(&n); err != nil {
		t.Fatalf("count auth codes: %v", err)
	}
	return n
}

func countOAuthRefreshTokens(t *testing.T, db *sql.DB, username, clientID string) int {
	t.Helper()
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM oauth_refresh_tokens WHERE username = ? AND client_id = ?", username, clientID).Scan(&n); err != nil {
		t.Fatalf("count refresh tokens: %v", err)
	}
	return n
}

func TestDeleteOAuthClientRowsByUser_DeletesBothClientsOnly(t *testing.T) {
	db := openTestDB(t)
	expires := time.Now().Add(time.Hour).UnixMilli()
	for _, c := range []struct{ user, client, code, token string }{
		{"alice", "cloud-backup", "a-web-code", "a-web-token"},
		{"alice", "cloud-backup-device", "a-dev-code", "a-dev-token"},
		{"alice", "gamebacklog-web", "a-gb-code", "a-gb-token"},
		{"bob", "cloud-backup", "b-web-code", "b-web-token"},
	} {
		SaveOAuthAuthCode(db, c.code, c.client, "https://example.com/cb", "", "", expires, c.user) //nolint:errcheck
		SaveOAuthRefreshToken(db, c.token, c.client, expires, c.user)                              //nolint:errcheck
	}

	if err := DeleteOAuthClientRowsByUser(db, "alice", []string{"cloud-backup", "cloud-backup-device"}); err != nil {
		t.Fatalf("DeleteOAuthClientRowsByUser: %v", err)
	}

	for _, client := range []string{"cloud-backup", "cloud-backup-device"} {
		if n := countOAuthAuthCodes(t, db, "alice", client); n != 0 {
			t.Errorf("alice %s auth codes = %d, want 0", client, n)
		}
		if n := countOAuthRefreshTokens(t, db, "alice", client); n != 0 {
			t.Errorf("alice %s refresh tokens = %d, want 0", client, n)
		}
	}
	if n := countOAuthAuthCodes(t, db, "alice", "gamebacklog-web"); n != 1 {
		t.Errorf("alice gamebacklog auth codes = %d, want 1", n)
	}
	if n := countOAuthRefreshTokens(t, db, "alice", "gamebacklog-web"); n != 1 {
		t.Errorf("alice gamebacklog refresh tokens = %d, want 1", n)
	}
	if n := countOAuthRefreshTokens(t, db, "bob", "cloud-backup"); n != 1 {
		t.Errorf("bob cloud-backup refresh tokens = %d, want 1 (other user untouched)", n)
	}
}

func TestDeleteOAuthClientRowsByUser_RollsBackOnError(t *testing.T) {
	db := openTestDB(t)
	expires := time.Now().Add(time.Hour).UnixMilli()
	for _, c := range []struct{ client, code, token string }{
		{"cloud-backup", "web-code", "web-token"},
		{"cloud-backup-device", "dev-code", "dev-token"},
	} {
		SaveOAuthAuthCode(db, c.code, c.client, "https://example.com/cb", "", "", expires, "alice") //nolint:errcheck
		SaveOAuthRefreshToken(db, c.token, c.client, expires, "alice")                              //nolint:errcheck
	}
	if _, err := db.Exec(`CREATE TRIGGER abort_token_delete BEFORE DELETE ON oauth_refresh_tokens
		BEGIN SELECT RAISE(ABORT, 'refresh delete blocked'); END`); err != nil {
		t.Fatalf("create trigger: %v", err)
	}

	if err := DeleteOAuthClientRowsByUser(db, "alice", []string{"cloud-backup", "cloud-backup-device"}); err == nil {
		t.Fatal("expected an error when the token delete aborts")
	}

	// The auth code delete ran before the failing token delete; the rollback
	// must restore it, leaving nothing half-deleted.
	for _, client := range []string{"cloud-backup", "cloud-backup-device"} {
		if n := countOAuthAuthCodes(t, db, "alice", client); n != 1 {
			t.Errorf("alice %s auth codes = %d, want 1 after rollback", client, n)
		}
		if n := countOAuthRefreshTokens(t, db, "alice", client); n != 1 {
			t.Errorf("alice %s refresh tokens = %d, want 1 after rollback", client, n)
		}
	}
}

func TestDeleteOAuthClientRowsByUser_EmptyClientIDsNoOp(t *testing.T) {
	db := openTestDB(t)
	expires := time.Now().Add(time.Hour).UnixMilli()
	SaveOAuthRefreshToken(db, "web-token", "cloud-backup", expires, "alice") //nolint:errcheck

	if err := DeleteOAuthClientRowsByUser(db, "alice", nil); err != nil {
		t.Fatalf("DeleteOAuthClientRowsByUser(nil): %v", err)
	}
	if n := countOAuthRefreshTokens(t, db, "alice", "cloud-backup"); n != 1 {
		t.Errorf("refresh tokens = %d, want 1 (no-op)", n)
	}
}

func TestDeleteOAuthRefreshTokensByUserExcludingClient(t *testing.T) {
	db := openTestDB(t)
	expires := time.Now().Add(time.Hour).UnixMilli()
	for _, c := range []struct{ user, client, token string }{
		{"alice", "cloud-backup", "a-web"},
		{"alice", "cloud-backup-device", "a-dev"},
		{"alice", "gamebacklog-web", "a-gb"},
		{"bob", "cloud-backup", "b-web"},
	} {
		SaveOAuthRefreshToken(db, c.token, c.client, expires, c.user) //nolint:errcheck
	}

	if err := DeleteOAuthRefreshTokensByUserExcludingClient(db, "alice", "cloud-backup-device"); err != nil {
		t.Fatalf("DeleteOAuthRefreshTokensByUserExcludingClient: %v", err)
	}
	if n := countOAuthRefreshTokens(t, db, "alice", "cloud-backup-device"); n != 1 {
		t.Errorf("device refresh tokens = %d, want 1 (excluded)", n)
	}
	if n := countOAuthRefreshTokens(t, db, "alice", "cloud-backup"); n != 0 {
		t.Errorf("web refresh tokens = %d, want 0", n)
	}
	if n := countOAuthRefreshTokens(t, db, "alice", "gamebacklog-web"); n != 0 {
		t.Errorf("gamebacklog refresh tokens = %d, want 0", n)
	}
	if n := countOAuthRefreshTokens(t, db, "bob", "cloud-backup"); n != 1 {
		t.Errorf("bob refresh tokens = %d, want 1 (other user untouched)", n)
	}
}

// ─── Client secrets at rest ───────────────────────────────────────────────────

// codeError is a synthetic SQLite error with a chosen result code, so
// retryableLock can be tested without provoking a real lock.
type codeError int

func (e codeError) Error() string { return "synthetic sqlite error" }
func (e codeError) Code() int     { return int(e) }

func TestRetryableLock(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"busy", codeError(5), true},
		{"locked", codeError(6), true},
		{"other code", codeError(11), false},
		{"generic", errors.New("database disk image is malformed"), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := retryableLock(c.err); got != c.want {
				t.Errorf("retryableLock(%v) = %v, want %v", c.err, got, c.want)
			}
		})
	}
}

func TestMigrateClearsNonExemptClientSecrets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "am.db")
	hash := func(s string) string {
		h := sha256.Sum256([]byte(s))
		return hex.EncodeToString(h[:])
	}

	db1, err := Open(path)
	if err != nil {
		t.Fatalf("first Open: %v", err)
	}
	if err := UpsertOAuthClient(db1, &OAuthClient{
		ClientID:         "claude-mcp",
		ClientSecretHash: hash("mcp-plain"),
		ClientSecret:     "mcp-plain",
		RedirectURIs:     []string{"https://claude.ai/api/mcp/auth_callback"},
		Name:             "Claude",
		Audience:         "mcp",
	}); err != nil {
		t.Fatalf("UpsertOAuthClient(claude-mcp): %v", err)
	}
	if err := UpsertOAuthClient(db1, &OAuthClient{
		ClientID:         "cloud-backup",
		ClientSecretHash: hash("cb-plain"),
		ClientSecret:     "cb-plain",
		RedirectURIs:     []string{"http://localhost:8085/backup/oauth/callback"},
		Name:             "Cloud Backup",
		Audience:         "cloud-backup",
	}); err != nil {
		t.Fatalf("UpsertOAuthClient(cloud-backup): %v", err)
	}
	if err := db1.Close(); err != nil {
		t.Fatalf("close first DB: %v", err)
	}

	// Second open runs the erasure migration: cloud-backup is erased, claude-mcp kept.
	// Count scrub runs so the no-op third open is observable: dropping the
	// AND client_secret != '' clause makes every open scrub, failing this.
	origScrub := runErasedClientSecretScrub
	scrubs := 0
	runErasedClientSecretScrub = func(*sql.DB) { scrubs++ }
	t.Cleanup(func() { runErasedClientSecretScrub = origScrub })

	db2, err := Open(path)
	if err != nil {
		t.Fatalf("second Open: %v", err)
	}
	if scrubs != 1 {
		t.Errorf("scrub runs after second Open = %d, want 1 (rows erased)", scrubs)
	}
	mcp, err := GetOAuthClient(db2, "claude-mcp")
	if err != nil || mcp == nil {
		t.Fatalf("GetOAuthClient(claude-mcp): %v", err)
	}
	if mcp.ClientSecret != "mcp-plain" {
		t.Errorf("claude-mcp ClientSecret = %q, want kept plaintext", mcp.ClientSecret)
	}
	if mcp.ClientSecretHash != hash("mcp-plain") {
		t.Errorf("claude-mcp hash changed: %q", mcp.ClientSecretHash)
	}
	cb, err := GetOAuthClient(db2, "cloud-backup")
	if err != nil || cb == nil {
		t.Fatalf("GetOAuthClient(cloud-backup): %v", err)
	}
	if cb.ClientSecret != "" {
		t.Errorf("cloud-backup ClientSecret = %q, want erased", cb.ClientSecret)
	}
	if cb.ClientSecretHash != hash("cb-plain") {
		t.Errorf("cloud-backup hash changed: %q", cb.ClientSecretHash)
	}

	// Third open is a no-op: both rows read the same and nothing is erased,
	// so the scrub must not run again.
	if err := db2.Close(); err != nil {
		t.Fatalf("close second DB: %v", err)
	}
	db3, err := Open(path)
	if err != nil {
		t.Fatalf("third Open: %v", err)
	}
	defer db3.Close()
	if scrubs != 1 {
		t.Errorf("scrub runs after third Open = %d, want 1 (no-op open must not scrub)", scrubs)
	}
	mcp3, err := GetOAuthClient(db3, "claude-mcp")
	if err != nil || mcp3 == nil {
		t.Fatalf("third GetOAuthClient(claude-mcp): %v", err)
	}
	if mcp3.ClientSecret != "mcp-plain" {
		t.Errorf("claude-mcp ClientSecret after no-op open = %q, want kept plaintext", mcp3.ClientSecret)
	}
	cb3, err := GetOAuthClient(db3, "cloud-backup")
	if err != nil || cb3 == nil {
		t.Fatalf("third GetOAuthClient(cloud-backup): %v", err)
	}
	if cb3.ClientSecret != "" {
		t.Errorf("cloud-backup ClientSecret after no-op open = %q, want erased", cb3.ClientSecret)
	}
}

// ─── Login lockouts ───────────────────────────────────────────────────────────

const (
	lockoutDayMs  int64 = 24 * 60 * 60 * 1000
	lockoutHourMs int64 = 60 * 60 * 1000
	lockoutMax    int   = 5
)

func TestLoginLockout_ReserveUntilLock(t *testing.T) {
	db := openTestDB(t)
	t0 := int64(1_700_000_000_000)

	until, err := LoginLockedUntil(db, "alice", t0)
	if err != nil {
		t.Fatalf("LoginLockedUntil(fresh): %v", err)
	}
	if until != 0 {
		t.Fatalf("fresh LoginLockedUntil = %d, want 0", until)
	}

	for i := 1; i <= lockoutMax-1; i++ {
		got, allowed, err := ReserveLoginAttempt(db, "alice", t0, lockoutDayMs, lockoutMax, lockoutDayMs)
		if err != nil {
			t.Fatalf("ReserveLoginAttempt #%d: %v", i, err)
		}
		if !allowed {
			t.Fatalf("ReserveLoginAttempt #%d allowed = false, want true", i)
		}
		if got != 0 {
			t.Fatalf("ReserveLoginAttempt #%d = %d, want 0", i, got)
		}
		until, err = LoginLockedUntil(db, "alice", t0)
		if err != nil {
			t.Fatalf("LoginLockedUntil after #%d: %v", i, err)
		}
		if until != 0 {
			t.Fatalf("LoginLockedUntil after #%d = %d, want 0", i, until)
		}
	}

	got, allowed, err := ReserveLoginAttempt(db, "alice", t0, lockoutDayMs, lockoutMax, lockoutDayMs)
	if err != nil {
		t.Fatalf("ReserveLoginAttempt #%d: %v", lockoutMax, err)
	}
	if !allowed {
		t.Fatalf("ReserveLoginAttempt #%d allowed = false, want true (the attempt that reaches the limit is allowed)", lockoutMax)
	}
	want := t0 + lockoutDayMs
	if got != want {
		t.Fatalf("ReserveLoginAttempt #%d = %d, want %d", lockoutMax, got, want)
	}
	until, err = LoginLockedUntil(db, "alice", t0+1)
	if err != nil {
		t.Fatalf("LoginLockedUntil at t0+1: %v", err)
	}
	if until != want {
		t.Fatalf("LoginLockedUntil at t0+1 = %d, want %d", until, want)
	}

	// The next reserve is refused and changes nothing.
	got, allowed, err = ReserveLoginAttempt(db, "alice", t0+1, lockoutDayMs, lockoutMax, lockoutDayMs)
	if err != nil {
		t.Fatalf("ReserveLoginAttempt while locked: %v", err)
	}
	if allowed {
		t.Errorf("ReserveLoginAttempt while locked allowed = true, want false")
	}
	if got != want {
		t.Errorf("ReserveLoginAttempt while locked = %d, want %d", got, want)
	}
	var count int
	var updatedAt int64
	if err := db.QueryRow("SELECT fail_count, updated_at FROM login_lockouts WHERE username = 'alice'").Scan(&count, &updatedAt); err != nil {
		t.Fatalf("query lockout row: %v", err)
	}
	if count != lockoutMax {
		t.Errorf("fail_count while locked = %d, want %d", count, lockoutMax)
	}
	if updatedAt != t0 {
		t.Errorf("updated_at while locked = %d, want %d (row unchanged)", updatedAt, t0)
	}
}

func TestLoginLockout_LockedExpires(t *testing.T) {
	db := openTestDB(t)
	t0 := int64(1_700_000_000_000)

	for i := 1; i <= lockoutMax; i++ {
		if _, allowed, err := ReserveLoginAttempt(db, "alice", t0, lockoutDayMs, lockoutMax, lockoutDayMs); err != nil || !allowed {
			t.Fatalf("ReserveLoginAttempt #%d: allowed=%v err=%v", i, allowed, err)
		}
	}

	until, err := LoginLockedUntil(db, "alice", t0+lockoutDayMs)
	if err != nil {
		t.Fatalf("LoginLockedUntil at expiry: %v", err)
	}
	if until != 0 {
		t.Fatalf("LoginLockedUntil at expiry = %d, want 0", until)
	}

	got, allowed, err := ReserveLoginAttempt(db, "alice", t0+lockoutDayMs+1, lockoutDayMs, lockoutMax, lockoutDayMs)
	if err != nil {
		t.Fatalf("ReserveLoginAttempt after expiry: %v", err)
	}
	if !allowed {
		t.Errorf("ReserveLoginAttempt after expiry allowed = false, want true")
	}
	if got != 0 {
		t.Errorf("ReserveLoginAttempt after expiry = %d, want 0", got)
	}
	var count int
	if err := db.QueryRow("SELECT fail_count FROM login_lockouts WHERE username = 'alice'").Scan(&count); err != nil {
		t.Fatalf("query fail_count: %v", err)
	}
	if count != 1 {
		t.Fatalf("fail_count after expiry = %d, want 1", count)
	}
}

func TestLoginLockout_CountResetsAfterWindow(t *testing.T) {
	db := openTestDB(t)
	t0 := int64(1_700_000_000_000)

	for i := 1; i <= 4; i++ {
		got, allowed, err := ReserveLoginAttempt(db, "alice", t0, lockoutDayMs, lockoutMax, lockoutDayMs)
		if err != nil {
			t.Fatalf("ReserveLoginAttempt at t0 #%d: %v", i, err)
		}
		if !allowed {
			t.Fatalf("ReserveLoginAttempt at t0 #%d allowed = false, want true", i)
		}
		if got != 0 {
			t.Fatalf("ReserveLoginAttempt at t0 #%d = %d, want 0", i, got)
		}
	}

	t1 := t0 + lockoutDayMs + 1
	got, allowed, err := ReserveLoginAttempt(db, "alice", t1, lockoutDayMs, lockoutMax, lockoutDayMs)
	if err != nil {
		t.Fatalf("ReserveLoginAttempt at t1: %v", err)
	}
	if !allowed {
		t.Fatalf("ReserveLoginAttempt at t1 allowed = false, want true")
	}
	if got != 0 {
		t.Fatalf("ReserveLoginAttempt at t1 = %d, want 0 (window reset)", got)
	}
	var count int
	if err := db.QueryRow("SELECT fail_count FROM login_lockouts WHERE username = 'alice'").Scan(&count); err != nil {
		t.Fatalf("query fail_count after window reset: %v", err)
	}
	if count != 1 {
		t.Errorf("fail_count after window reset = %d, want 1", count)
	}
	for i := 1; i <= lockoutMax-2; i++ {
		got, allowed, err := ReserveLoginAttempt(db, "alice", t1, lockoutDayMs, lockoutMax, lockoutDayMs)
		if err != nil {
			t.Fatalf("ReserveLoginAttempt at t1 extra #%d: %v", i, err)
		}
		if !allowed {
			t.Fatalf("ReserveLoginAttempt at t1 extra #%d allowed = false, want true", i)
		}
		if got != 0 {
			t.Fatalf("ReserveLoginAttempt at t1 extra #%d = %d, want 0", i, got)
		}
	}

	got, allowed, err = ReserveLoginAttempt(db, "alice", t1, lockoutDayMs, lockoutMax, lockoutDayMs)
	if err != nil {
		t.Fatalf("ReserveLoginAttempt fifth at t1: %v", err)
	}
	if !allowed {
		t.Errorf("ReserveLoginAttempt fifth at t1 allowed = false, want true")
	}
	if want := t1 + lockoutDayMs; got != want {
		t.Fatalf("ReserveLoginAttempt fifth at t1 = %d, want %d", got, want)
	}
}

func TestLoginLockout_LockedReserveRefused(t *testing.T) {
	db := openTestDB(t)
	t0 := int64(1_700_000_000_000)

	for i := 1; i <= lockoutMax; i++ {
		if _, allowed, err := ReserveLoginAttempt(db, "alice", t0, lockoutDayMs, lockoutMax, lockoutDayMs); err != nil || !allowed {
			t.Fatalf("ReserveLoginAttempt #%d: allowed=%v err=%v", i, allowed, err)
		}
	}

	got, allowed, err := ReserveLoginAttempt(db, "alice", t0+lockoutHourMs, lockoutDayMs, lockoutMax, lockoutDayMs)
	if err != nil {
		t.Fatalf("ReserveLoginAttempt while locked: %v", err)
	}
	if allowed {
		t.Errorf("ReserveLoginAttempt while locked allowed = true, want false")
	}
	want := t0 + lockoutDayMs
	if got != want {
		t.Errorf("ReserveLoginAttempt while locked = %d, want %d", got, want)
	}
	until, err := LoginLockedUntil(db, "alice", t0+lockoutHourMs)
	if err != nil {
		t.Fatalf("LoginLockedUntil while locked: %v", err)
	}
	if until != want {
		t.Fatalf("LoginLockedUntil while locked = %d, want %d", until, want)
	}
	var count int
	var updatedAt int64
	if err := db.QueryRow("SELECT fail_count, updated_at FROM login_lockouts WHERE username = 'alice'").Scan(&count, &updatedAt); err != nil {
		t.Fatalf("query lockout row: %v", err)
	}
	if count != lockoutMax {
		t.Errorf("fail_count while locked = %d, want %d", count, lockoutMax)
	}
	if updatedAt != t0 {
		t.Errorf("updated_at while locked = %d, want %d (row unchanged)", updatedAt, t0)
	}
}

func TestLoginLockout_Clear(t *testing.T) {
	db := openTestDB(t)
	t0 := int64(1_700_000_000_000)

	for i := 1; i <= lockoutMax; i++ {
		if _, allowed, err := ReserveLoginAttempt(db, "alice", t0, lockoutDayMs, lockoutMax, lockoutDayMs); err != nil || !allowed {
			t.Fatalf("ReserveLoginAttempt #%d: allowed=%v err=%v", i, allowed, err)
		}
	}

	if err := ClearLoginLockout(db, "alice"); err != nil {
		t.Fatalf("ClearLoginLockout: %v", err)
	}
	until, err := LoginLockedUntil(db, "alice", t0)
	if err != nil {
		t.Fatalf("LoginLockedUntil after clear: %v", err)
	}
	if until != 0 {
		t.Fatalf("LoginLockedUntil after clear = %d, want 0", until)
	}
	if err := ClearLoginLockout(db, "missing"); err != nil {
		t.Fatalf("ClearLoginLockout(missing): %v", err)
	}
	got, allowed, err := ReserveLoginAttempt(db, "alice", t0, lockoutDayMs, lockoutMax, lockoutDayMs)
	if err != nil {
		t.Fatalf("ReserveLoginAttempt after clear: %v", err)
	}
	if !allowed {
		t.Errorf("ReserveLoginAttempt after clear allowed = false, want true")
	}
	if got != 0 {
		t.Errorf("ReserveLoginAttempt after clear = %d, want 0", got)
	}
}

func TestLoginLockout_PrunesExpiredRows(t *testing.T) {
	db := openTestDB(t)
	t0 := int64(1_700_000_000_000)

	for i := 1; i <= lockoutMax; i++ {
		if _, allowed, err := ReserveLoginAttempt(db, "old", t0, lockoutDayMs, lockoutMax, lockoutDayMs); err != nil || !allowed {
			t.Fatalf("ReserveLoginAttempt old #%d: allowed=%v err=%v", i, allowed, err)
		}
	}

	if _, allowed, err := ReserveLoginAttempt(db, "new", t0+lockoutDayMs+1, lockoutDayMs, lockoutMax, lockoutDayMs); err != nil || !allowed {
		t.Fatalf("ReserveLoginAttempt new: allowed=%v err=%v", allowed, err)
	}

	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM login_lockouts WHERE username = 'old'").Scan(&n); err != nil {
		t.Fatalf("count old rows: %v", err)
	}
	if n != 0 {
		t.Fatalf("old row count = %d, want 0 after prune", n)
	}
}

func TestLoginLockout_PerKeyIsolation(t *testing.T) {
	db := openTestDB(t)
	t0 := int64(1_700_000_000_000)

	for i := 1; i <= lockoutMax; i++ {
		if _, allowed, err := ReserveLoginAttempt(db, "alice", t0, lockoutDayMs, lockoutMax, lockoutDayMs); err != nil || !allowed {
			t.Fatalf("ReserveLoginAttempt alice #%d: allowed=%v err=%v", i, allowed, err)
		}
	}

	until, err := LoginLockedUntil(db, "alice", t0)
	if err != nil {
		t.Fatalf("LoginLockedUntil(alice): %v", err)
	}
	if until != t0+lockoutDayMs {
		t.Fatalf("LoginLockedUntil(alice) = %d, want %d", until, t0+lockoutDayMs)
	}
	for _, name := range []string{"bob", "nobody"} {
		until, err := LoginLockedUntil(db, name, t0)
		if err != nil {
			t.Fatalf("LoginLockedUntil(%s): %v", name, err)
		}
		if until != 0 {
			t.Fatalf("LoginLockedUntil(%s) = %d, want 0", name, until)
		}
	}
}

func TestLoginLockout_ConcurrentReserve(t *testing.T) {
	d, err := Open(filepath.Join(t.TempDir(), "lockout.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { d.Close() })

	const n = 20
	t0 := int64(1_700_000_000_000)
	type result struct {
		until   int64
		allowed bool
		err     error
	}
	results := make([]result, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			until, allowed, err := ReserveLoginAttempt(d, "alice", t0, lockoutDayMs, lockoutMax, lockoutDayMs)
			results[i] = result{until, allowed, err}
		}(i)
	}
	close(start)
	wg.Wait()

	allowedCount := 0
	for i, r := range results {
		if r.err != nil {
			t.Errorf("reserve #%d err = %v, want nil (no database is locked)", i, r.err)
			continue
		}
		if r.allowed {
			allowedCount++
		}
	}
	if allowedCount != lockoutMax {
		t.Errorf("allowed count = %d, want %d", allowedCount, lockoutMax)
	}
	if refusedCount := n - allowedCount; refusedCount != n-lockoutMax {
		t.Errorf("refused count = %d, want %d", refusedCount, n-lockoutMax)
	}

	var failCount int
	var lockedUntil int64
	if err := d.QueryRow("SELECT fail_count, locked_until FROM login_lockouts WHERE username = 'alice'").Scan(&failCount, &lockedUntil); err != nil {
		t.Fatalf("query alice lockout row: %v", err)
	}
	if failCount != lockoutMax {
		t.Errorf("fail_count = %d, want %d", failCount, lockoutMax)
	}
	if want := t0 + lockoutDayMs; lockedUntil != want {
		t.Errorf("locked_until = %d, want %d", lockedUntil, want)
	}
}
