package db

import (
	"database/sql"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite"
)

func Open(dbPath string) (*sql.DB, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0755); err != nil {
		return nil, err
	}
	// Per-connection pragmas go in the DSN: a PRAGMA run on *sql.DB reaches
	// one pooled connection only, so every other connection would get
	// busy_timeout 0 and fail with "database is locked" instead of waiting.
	db, err := sql.Open("sqlite", dbPath+"?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)")
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec("PRAGMA journal_mode = WAL"); err != nil {
		return nil, err
	}
	if err := migrate(db); err != nil {
		return nil, err
	}
	return db, nil
}

func migrate(db *sql.DB) error {
	_, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS credentials (
			id              INTEGER PRIMARY KEY CHECK (id = 1),
			username        TEXT NOT NULL,
			hash            TEXT NOT NULL,
			salt            TEXT NOT NULL,
			totp_secret     TEXT NOT NULL,
			recovery_codes  TEXT
		);

		CREATE TABLE IF NOT EXISTS users (
			id              INTEGER PRIMARY KEY AUTOINCREMENT,
			username        TEXT NOT NULL UNIQUE,
			hash            TEXT NOT NULL,
			salt            TEXT NOT NULL,
			totp_secret     TEXT NOT NULL DEFAULT '',
			recovery_codes  TEXT,
			is_admin        INTEGER NOT NULL DEFAULT 0,
			created_at      INTEGER NOT NULL DEFAULT 0
		);

		CREATE TABLE IF NOT EXISTS refresh_tokens (
			token      TEXT PRIMARY KEY,
			expires_at INTEGER NOT NULL
		);

		CREATE TABLE IF NOT EXISTS pending_setup (
			id         INTEGER PRIMARY KEY CHECK (id = 1),
			secret     TEXT NOT NULL,
			created_at INTEGER NOT NULL
		);

		CREATE TABLE IF NOT EXISTS passkey_credentials (
			credential_id TEXT PRIMARY KEY,
			public_key    TEXT NOT NULL,
			counter       INTEGER NOT NULL DEFAULT 0,
			device_name   TEXT,
			created_at    TEXT NOT NULL
		);

		CREATE TABLE IF NOT EXISTS webauthn_challenges (
			id         INTEGER PRIMARY KEY CHECK (id = 1),
			challenge  TEXT NOT NULL,
			created_at INTEGER NOT NULL
		);

		CREATE TABLE IF NOT EXISTS webauthn_sessions (
			purpose    TEXT PRIMARY KEY,
			challenge  TEXT NOT NULL,
			created_at INTEGER NOT NULL
		);

		CREATE TABLE IF NOT EXISTS setup_state (
			id          INTEGER PRIMARY KEY CHECK (id = 1),
			username    TEXT,
			hash        TEXT,
			salt        TEXT,
			challenge   TEXT,
			created_at  INTEGER NOT NULL
		);

		CREATE TABLE IF NOT EXISTS oauth_clients (
			client_id          TEXT PRIMARY KEY,
			client_secret_hash TEXT NOT NULL,
			redirect_uris      TEXT NOT NULL,
			name               TEXT,
			audience           TEXT NOT NULL DEFAULT 'mcp'
		);

		CREATE TABLE IF NOT EXISTS oauth_auth_codes (
			code                   TEXT PRIMARY KEY,
			client_id              TEXT NOT NULL,
			redirect_uri           TEXT NOT NULL,
			code_challenge         TEXT,
			code_challenge_method  TEXT,
			expires_at             INTEGER NOT NULL,
			used                   INTEGER NOT NULL DEFAULT 0
		);

		CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
			token_hash  TEXT PRIMARY KEY,
			client_id   TEXT NOT NULL,
			expires_at  INTEGER NOT NULL
		);

		CREATE TABLE IF NOT EXISTS oauth_grants (
			username     TEXT NOT NULL,
			client_id    TEXT NOT NULL,
			granted_at   INTEGER NOT NULL,
			last_used_at INTEGER,
			remember     INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (username, client_id)
		);

		CREATE TABLE IF NOT EXISTS pending_invites (
			token       TEXT PRIMARY KEY,
			invited_by  TEXT NOT NULL,
			totp_secret TEXT,
			created_at  INTEGER NOT NULL
		);

		CREATE TABLE IF NOT EXISTS password_reset_tokens (
			token      TEXT PRIMARY KEY,
			username   TEXT NOT NULL,
			expires_at INTEGER NOT NULL,
			created_at INTEGER NOT NULL
		);

		CREATE TABLE IF NOT EXISTS email_verification_tokens (
			token      TEXT PRIMARY KEY,
			username   TEXT NOT NULL,
			email      TEXT NOT NULL,
			expires_at INTEGER NOT NULL,
			created_at INTEGER NOT NULL
		);

		-- Failed-password lockout per submitted username (trimmed, case kept).
		-- Includes unknown usernames so the lockout never reveals an account.
		CREATE TABLE IF NOT EXISTS login_lockouts (
			username     TEXT PRIMARY KEY,
			fail_count   INTEGER NOT NULL DEFAULT 0,
			locked_until INTEGER NOT NULL DEFAULT 0,
			updated_at   INTEGER NOT NULL DEFAULT 0
		);
	`)
	if err != nil {
		return err
	}

	// Additive column migrations for existing DBs.
	for _, stmt := range []string{
		`ALTER TABLE passkey_credentials ADD COLUMN backup_eligible INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE passkey_credentials ADD COLUMN backup_state    INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE passkey_credentials ADD COLUMN username        TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE refresh_tokens      ADD COLUMN username        TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE oauth_auth_codes    ADD COLUMN username        TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE oauth_refresh_tokens ADD COLUMN username       TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE users               ADD COLUMN email           TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE oauth_clients       ADD COLUMN client_secret           TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE oauth_clients       ADD COLUMN backchannel_logout_uri  TEXT NOT NULL DEFAULT ''`,
	} {
		if _, err := db.Exec(stmt); err != nil && !isAlreadyExistsErr(err) {
			return err
		}
	}

	// OAuth client secrets are hash-only at rest, except claude-mcp: its
	// plaintext is served by /api/mcp-client (handler/mcp.go) and setup's
	// rotation check requires it non-empty (setup.go seedMCPClient). Every
	// other client authenticates by client_secret_hash only (handler/oauth.go
	// TokenPOST), so its plaintext is erased. Runs on every start so secrets
	// re-inserted by external rotation tooling (homelab-infra gen-client,
	// setup-authz-sso) are erased again on the next restart.
	// client_secret != '' matters: SQLite changes() counts matched rows even
	// when the value is unchanged, so without it all non-exempt rows match
	// on every restart and the scrub below would fire every time.
	res, err := db.Exec(`UPDATE oauth_clients SET client_secret = '' WHERE client_id != 'claude-mcp' AND client_secret != ''`)
	if err != nil {
		if !retryableLock(err) {
			// A corrupt or unreadable DB must fail startup: silently keeping
			// plaintext would defeat the whole erasure.
			return err
		}
		// A busy write lock must not fail startup: the UPDATE re-runs on the
		// next start, so the plaintext is still erased eventually.
		log.Printf("warn: erasing plaintext client_secret (will retry next start): %v", err)
	} else if n, _ := res.RowsAffected(); n > 0 {
		// Best-effort scrub: erased plaintext can survive in free pages and
		// the WAL, but a busy live DB is logged, never allowed to fail db.Open.
		log.Printf("erased plaintext client_secret from %d OAuth client row(s)", n)
		runErasedClientSecretScrub(db)
	}

	// Migrate single-user credentials row → users table (upgrade path).
	if _, err := db.Exec(`
		INSERT OR IGNORE INTO users (username, hash, salt, totp_secret, recovery_codes, is_admin, created_at)
		SELECT username, hash, salt, totp_secret, recovery_codes, 1,
		       CAST(strftime('%s','now') AS INTEGER) * 1000
		FROM credentials
		WHERE NOT EXISTS (SELECT 1 FROM users)
	`); err != nil {
		return err
	}

	// Back-fill username on existing passkey_credentials to the migrated user.
	if _, err := db.Exec(`
		UPDATE passkey_credentials
		SET username = COALESCE((SELECT username FROM credentials LIMIT 1), '')
		WHERE username = ''
	`); err != nil {
		return err
	}

	// Back-fill username on existing session tokens.
	if _, err := db.Exec(`
		UPDATE refresh_tokens
		SET username = COALESCE((SELECT username FROM credentials LIMIT 1), '')
		WHERE username = ''
	`); err != nil {
		return err
	}
	if _, err := db.Exec(`
		UPDATE oauth_auth_codes
		SET username = COALESCE((SELECT username FROM credentials LIMIT 1), '')
		WHERE username = ''
	`); err != nil {
		return err
	}
	if _, err := db.Exec(`
		UPDATE oauth_refresh_tokens
		SET username = COALESCE((SELECT username FROM credentials LIMIT 1), '')
		WHERE username = ''
	`); err != nil {
		return err
	}

	// Existing passkeys assumed backup-eligible (iCloud Keychain / platform passkeys).
	if _, err := db.Exec(`UPDATE passkey_credentials SET backup_eligible = 1 WHERE backup_eligible = 0`); err != nil {
		return err
	}

	return nil
}

func isAlreadyExistsErr(err error) bool {
	return err != nil && (strings.Contains(err.Error(), "duplicate column") || strings.Contains(err.Error(), "already exists"))
}

// retryableLock reports whether err is a transient SQLite busy (5) or locked
// (6) error. Such an error can clear on its own, so the erasure UPDATE is
// retried on the next start. Any other error (e.g. SQLITE_CORRUPT) must fail
// db.Open rather than leave plaintext in place.
func retryableLock(err error) bool {
	var coder interface{ Code() int }
	if errors.As(err, &coder) {
		return coder.Code() == 5 || coder.Code() == 6 // SQLITE_BUSY, SQLITE_LOCKED
	}
	return false
}

// runErasedClientSecretScrub is a variable so tests can count scrub runs.
var runErasedClientSecretScrub = scrubErasedClientSecrets

// scrubErasedClientSecrets rewrites the DB file so erased client_secret
// plaintext does not survive in free pages or the WAL. Best-effort by
// design: it runs only on the start that actually erased something, and
// any busy/lock failure is logged instead of failing db.Open.
func scrubErasedClientSecrets(db *sql.DB) {
	// wal_checkpoint(TRUNCATE) returns (busy, log, checkpointed); busy != 0
	// means another connection held the DB and old WAL frames remain.
	var ckBusy, ckLog, ckDone int
	if err := db.QueryRow(`PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&ckBusy, &ckLog, &ckDone); err != nil {
		log.Printf("warn: wal_checkpoint before VACUUM (erased client_secret): %v", err)
	} else if ckBusy != 0 {
		log.Printf("warn: WAL checkpoint busy (erased client_secret); old WAL frames persist until the next checkpoint")
	}
	if _, err := db.Exec(`VACUUM`); err != nil {
		log.Printf("warn: VACUUM (erased client_secret): %v — free pages may retain plaintext until the next successful VACUUM", err)
		return
	}
	if err := db.QueryRow(`PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&ckBusy, &ckLog, &ckDone); err != nil {
		log.Printf("warn: wal_checkpoint after VACUUM (erased client_secret): %v", err)
	} else if ckBusy != 0 {
		log.Printf("warn: WAL checkpoint busy after VACUUM; the old WAL file persists until the next checkpoint")
	}
}
