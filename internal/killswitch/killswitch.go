// Package killswitch is the shared global sign-out used by the admin endpoint
// and the rotate-keys CLI: rotate the signing key ring and clear every session,
// OAuth refresh token, auth code, grant and WebAuthn challenge.
package killswitch

import (
	"database/sql"

	"account-manager/internal/db"
	"account-manager/internal/keys"
)

// Result is the outcome of one kill-switch run.
type Result struct {
	KID          string
	Sessions     int64
	OAuthRefresh int64
	AuthCodes    int64
	Grants       int64
	KeepOld      bool
}

// Rotate rotates the signing key ring and clears all sessions and tokens. When
// keepOld is false (the default) the old public key is dropped immediately.
// If key rotation fails, nothing in the database is deleted.
func Rotate(sqlDB *sql.DB, dataDir string, keepOld bool) (*keys.KeyPair, Result, error) {
	kp, err := keys.Rotate(dataDir, keepOld)
	if err != nil {
		return nil, Result{}, err
	}
	sessions, oauthRefresh, authCodes, grants, err := db.ClearAllSessionsAndTokens(sqlDB)
	if err != nil {
		return kp, Result{KID: kp.ActiveKID(), KeepOld: keepOld}, err
	}
	return kp, Result{
		KID:          kp.ActiveKID(),
		Sessions:     sessions,
		OAuthRefresh: oauthRefresh,
		AuthCodes:    authCodes,
		Grants:       grants,
		KeepOld:      keepOld,
	}, nil
}
