package main

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"os"

	"github.com/joho/godotenv"

	"account-manager/internal/config"
	"account-manager/internal/db"
	"account-manager/internal/handler"
	"account-manager/internal/killswitch"
	"account-manager/internal/setup"
)

const rotateKeysUsage = `usage: account-manager rotate-keys [--keep-old]

Global sign-out (kill switch): rotate the signing key and clear every browser
session, OAuth refresh token, auth code, OAuth grant and WebAuthn challenge.

The old signing key is dropped immediately unless --keep-old is set, in which
case it stays in JWKS for an overlap window. Grants are always cleared.
`

func main() {
	// Load .env if present (ignored in production where vars are set directly).
	_ = godotenv.Load()

	cfg := config.Load()

	if len(os.Args) > 1 && os.Args[1] == "rotate-keys" {
		os.Exit(runRotateKeys(cfg, os.Args[2:], os.Stdout, os.Stderr))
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
// every session, OAuth refresh token, auth code, OAuth grant and WebAuthn
// state. Pass --keep-old to keep the previous public key in the JWKS ring so
// old tokens stay valid until the next rotation (or until keys/retired is
// emptied). Unknown flags are rejected.
func runRotateKeys(cfg *config.Config, args []string, out, errOut io.Writer) int {
	keepOld := false
	for _, a := range args {
		switch a {
		case "-h", "--help":
			fmt.Fprint(out, rotateKeysUsage)
			return 0
		case "--keep-old":
			keepOld = true
		default:
			fmt.Fprintf(errOut, "rotate-keys: unknown argument %q\n\n%s", a, rotateKeysUsage)
			return 2
		}
	}
	sqlDB, err := db.Open(cfg.DBPath)
	if err != nil {
		fmt.Fprintf(errOut, "open database: %v\n", err)
		return 1
	}
	defer sqlDB.Close()
	_, res, err := killswitch.Rotate(sqlDB, cfg.DataDir, keepOld)
	if err != nil {
		fmt.Fprintf(errOut, "rotate keys: %v\n", err)
		return 1
	}
	fmt.Fprintf(out, "Rotated signing key to kid %s (keep-old=%v)\n", res.KID, res.KeepOld)
	fmt.Fprintf(out, "Cleared %d browser session(s), %d OAuth refresh token(s), %d auth code(s), %d OAuth grant(s)\n",
		res.Sessions, res.OAuthRefresh, res.AuthCodes, res.Grants)
	return 0
}
