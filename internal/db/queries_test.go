package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"path/filepath"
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
