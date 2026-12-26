package main

import (
	"fmt"
	"log"
	"net/http"
	"os"

	"github.com/joho/godotenv"

	"account-manager/internal/config"
	"account-manager/internal/db"
	"account-manager/internal/handler"
	"account-manager/internal/keys"
	"account-manager/internal/setup"
)

func main() {
	// Load .env if present (ignored in production where vars are set directly).
	_ = godotenv.Load()

	cfg := config.Load()

	if len(os.Args) > 1 && os.Args[1] == "rotate-keys" {
		runRotateKeys(cfg, os.Args[2:])
		return
	}

	// Open DB (runs migrations).
	sqlDB, err := db.Open(cfg.DBPath)
	if err != nil {
		log.Fatalf("Failed to open database: %v", err)
	}

	// Run idempotent setup: key gen + OAuth client seeding.
	kp, err := setup.EnsureInitialized(cfg.DataDir,
		setup.ClientURIs{RedirectURI: cfg.GamebacklogRedirect, BackchannelURI: cfg.GamebacklogBackchannelURI},
		setup.ClientURIs{RedirectURI: cfg.ServiceManagerRedirect, BackchannelURI: cfg.ServiceManagerBackchannelURI},
		setup.ClientURIs{RedirectURI: cfg.ChoreChartRedirect, BackchannelURI: cfg.ChoreChartBackchannelURI},
		setup.ClientURIs{RedirectURI: cfg.ClaudePortalRedirect},
		setup.ClientURIs{RedirectURI: cfg.PiHealthRedirect, BackchannelURI: cfg.PiHealthBackchannelURI},
		setup.ClientURIs{RedirectURI: cfg.CloudBackupRedirect, BackchannelURI: cfg.CloudBackupBackchannelURI},
		sqlDB,
	)
	if err != nil {
		log.Fatalf("Setup failed: %v", err)
	}

	app := &handler.App{DB: sqlDB, Keys: kp, Cfg: cfg}

	r := newRouter(app, cfg)

	addr := fmt.Sprintf(":%s", cfg.Port)
	log.Printf("account-manager listening on %s", addr)
	if err := http.ListenAndServe(addr, r); err != nil {
		log.Fatalf("Server error: %v", err)
	}
}

// runRotateKeys is the global kill switch: rotate the signing key and clear
// every session, OAuth refresh token and auth code. Pass --keep-old to keep
// the previous public key in the JWKS ring so old tokens stay valid until the
// next rotation (or until keys/retired is emptied).
func runRotateKeys(cfg *config.Config, args []string) {
	keepOld := false
	for _, a := range args {
		if a == "--keep-old" {
			keepOld = true
		}
	}
	kp, err := keys.Rotate(cfg.DataDir, keepOld)
	if err != nil {
		log.Fatalf("rotate keys: %v", err)
	}
	sqlDB, err := db.Open(cfg.DBPath)
	if err != nil {
		log.Fatalf("open database: %v", err)
	}
	defer sqlDB.Close()
	sessions, oauthRefresh, authCodes, err := db.ClearAllSessionsAndTokens(sqlDB)
	if err != nil {
		log.Fatalf("clear sessions: %v", err)
	}
	fmt.Printf("Rotated signing key to kid %s (keep-old=%v)\n", kp.ActiveKID(), keepOld)
	fmt.Printf("Cleared %d browser session(s), %d OAuth refresh token(s), %d auth code(s)\n", sessions, oauthRefresh, authCodes)
}
