package setup

import (
	"database/sql"
	"io"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"account-manager/internal/db"
)

func openTestDB(t *testing.T) *sql.DB {
	t.Helper()
	sqlDB, err := db.Open(":memory:")
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { sqlDB.Close() })
	return sqlDB
}

func mustGetClient(t *testing.T, sqlDB *sql.DB, id string) *db.OAuthClient {
	t.Helper()
	c, err := db.GetOAuthClient(sqlDB, id)
	if err != nil {
		t.Fatalf("GetOAuthClient(%s): %v", id, err)
	}
	if c == nil {
		t.Fatalf("client %s not found", id)
	}
	return c
}

func countClients(t *testing.T, sqlDB *sql.DB) int {
	t.Helper()
	var n int
	if err := sqlDB.QueryRow(`SELECT COUNT(*) FROM oauth_clients`).Scan(&n); err != nil {
		t.Fatalf("count oauth_clients: %v", err)
	}
	return n
}

func TestSeedClaudePortalClientCreates(t *testing.T) {
	sqlDB := openTestDB(t)
	uri := "https://pi.example.ts.net/claude/oauth/callback"

	nc, err := seedClaudePortalClient(sqlDB, ClientURIs{RedirectURI: uri})
	if err != nil {
		t.Fatalf("seedClaudePortalClient: %v", err)
	}
	if nc != nil {
		t.Fatalf("expected nil credentials, got %+v", nc)
	}

	c := mustGetClient(t, sqlDB, "claude-portal")
	if c.Audience != "claude-portal" {
		t.Errorf("Audience = %q, want claude-portal", c.Audience)
	}
	if c.Name != "Claude Portal" {
		t.Errorf("Name = %q, want Claude Portal", c.Name)
	}
	if !reflect.DeepEqual(c.RedirectURIs, []string{uri}) {
		t.Errorf("RedirectURIs = %v, want [%s]", c.RedirectURIs, uri)
	}
	if c.BackchannelLogoutURI != "" {
		t.Errorf("BackchannelLogoutURI = %q, want empty", c.BackchannelLogoutURI)
	}
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(c.ClientSecretHash) {
		t.Errorf("ClientSecretHash %q is not 64 lowercase hex chars", c.ClientSecretHash)
	}
	if c.ClientSecret != "" {
		t.Errorf("stored ClientSecret = %q, want empty (hash-only)", c.ClientSecret)
	}
}

func TestSeedClaudePortalClientDefault(t *testing.T) {
	sqlDB := openTestDB(t)

	if _, err := seedClaudePortalClient(sqlDB, ClientURIs{}); err != nil {
		t.Fatalf("seedClaudePortalClient: %v", err)
	}
	c := mustGetClient(t, sqlDB, "claude-portal")
	want := []string{"http://localhost:7681/oauth/callback"}
	if !reflect.DeepEqual(c.RedirectURIs, want) {
		t.Errorf("RedirectURIs = %v, want %v", c.RedirectURIs, want)
	}
}

func TestSeedClaudePortalClientResync(t *testing.T) {
	sqlDB := openTestDB(t)
	a := "https://a.example.ts.net/claude/oauth/callback"
	b := "https://b.example.ts.net/claude/oauth/callback"

	if _, err := seedClaudePortalClient(sqlDB, ClientURIs{RedirectURI: a}); err != nil {
		t.Fatalf("first seed: %v", err)
	}

	c := mustGetClient(t, sqlDB, "claude-portal")
	c.ClientSecretHash = "rotated"
	if err := db.UpsertOAuthClient(sqlDB, c); err != nil {
		t.Fatalf("UpsertOAuthClient: %v", err)
	}

	nc, err := seedClaudePortalClient(sqlDB, ClientURIs{RedirectURI: b})
	if err != nil {
		t.Fatalf("second seed: %v", err)
	}
	if nc != nil {
		t.Errorf("second seed returned credentials %+v, want nil", nc)
	}
	got := mustGetClient(t, sqlDB, "claude-portal")
	if !reflect.DeepEqual(got.RedirectURIs, []string{b}) {
		t.Errorf("RedirectURIs = %v, want [%s]", got.RedirectURIs, b)
	}
	if got.ClientSecretHash != "rotated" {
		t.Errorf("ClientSecretHash = %q, want rotated (kept)", got.ClientSecretHash)
	}
}

func TestSeedClaudePortalClientIdempotent(t *testing.T) {
	sqlDB := openTestDB(t)
	uri := "https://pi.example.ts.net/claude/oauth/callback"

	if _, err := seedClaudePortalClient(sqlDB, ClientURIs{RedirectURI: uri}); err != nil {
		t.Fatalf("first seed: %v", err)
	}
	first := mustGetClient(t, sqlDB, "claude-portal")

	nc, err := seedClaudePortalClient(sqlDB, ClientURIs{RedirectURI: uri})
	if err != nil {
		t.Fatalf("second seed: %v", err)
	}
	if nc != nil {
		t.Errorf("second seed returned credentials %+v, want nil", nc)
	}
	second := mustGetClient(t, sqlDB, "claude-portal")
	if !reflect.DeepEqual(first, second) {
		t.Errorf("row changed on second seed: %+v -> %+v", first, second)
	}
	if n := countClients(t, sqlDB); n != 1 {
		t.Errorf("oauth_clients rows = %d, want 1", n)
	}
}

func TestSeedPiHealthClientCreates(t *testing.T) {
	sqlDB := openTestDB(t)
	uri := "https://pi.example.ts.net/health/oauth/callback"
	bc := "http://pi-health:8084/health/api/auth/backchannel-logout"

	nc, err := seedPiHealthClient(sqlDB, ClientURIs{RedirectURI: uri, BackchannelURI: bc})
	if err != nil {
		t.Fatalf("seedPiHealthClient: %v", err)
	}
	if nc == nil {
		t.Fatal("expected new credentials, got nil")
	}
	if nc.clientID != "pi-health" {
		t.Errorf("clientID = %q, want pi-health", nc.clientID)
	}
	if want := "Pi Health web client (copy these into homelab-infra env/pi-health.env)"; nc.label != want {
		t.Errorf("label = %q, want %q", nc.label, want)
	}
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(nc.clientSecret) {
		t.Errorf("clientSecret %q is not 64 lowercase hex chars", nc.clientSecret)
	}

	c := mustGetClient(t, sqlDB, "pi-health")
	if c.Audience != "pi-health" {
		t.Errorf("Audience = %q, want pi-health", c.Audience)
	}
	if c.Name != "Pi Health" {
		t.Errorf("Name = %q, want Pi Health", c.Name)
	}
	if !reflect.DeepEqual(c.RedirectURIs, []string{uri}) {
		t.Errorf("RedirectURIs = %v, want [%s]", c.RedirectURIs, uri)
	}
	if c.BackchannelLogoutURI != bc {
		t.Errorf("BackchannelLogoutURI = %q, want %q", c.BackchannelLogoutURI, bc)
	}
	if c.ClientSecretHash != sha256Hex(nc.clientSecret) {
		t.Errorf("ClientSecretHash = %q, want sha256 of the secret", c.ClientSecretHash)
	}
	if c.ClientSecret != "" {
		t.Errorf("stored ClientSecret = %q, want empty (hash-only)", c.ClientSecret)
	}
}

func TestSeedPiHealthClientDefault(t *testing.T) {
	sqlDB := openTestDB(t)

	nc, err := seedPiHealthClient(sqlDB, ClientURIs{})
	if err != nil {
		t.Fatalf("seedPiHealthClient: %v", err)
	}
	if nc == nil {
		t.Fatal("expected new credentials, got nil")
	}
	c := mustGetClient(t, sqlDB, "pi-health")
	want := []string{"http://localhost:8084/health/oauth/callback"}
	if !reflect.DeepEqual(c.RedirectURIs, want) {
		t.Errorf("RedirectURIs = %v, want %v", c.RedirectURIs, want)
	}
	if c.BackchannelLogoutURI != "" {
		t.Errorf("BackchannelLogoutURI = %q, want empty", c.BackchannelLogoutURI)
	}
}

func TestSeedPiHealthClientResync(t *testing.T) {
	sqlDB := openTestDB(t)
	a := ClientURIs{
		RedirectURI:    "https://a.example.ts.net/health/oauth/callback",
		BackchannelURI: "http://bc1:8084/health/api/auth/backchannel-logout",
	}
	b := ClientURIs{
		RedirectURI:    "https://b.example.ts.net/health/oauth/callback",
		BackchannelURI: "http://bc2:8084/health/api/auth/backchannel-logout",
	}

	if nc, err := seedPiHealthClient(sqlDB, a); err != nil || nc == nil {
		t.Fatalf("first seed: nc=%v err=%v", nc, err)
	}

	c := mustGetClient(t, sqlDB, "pi-health")
	c.ClientSecretHash = "rotated"
	if err := db.UpsertOAuthClient(sqlDB, c); err != nil {
		t.Fatalf("UpsertOAuthClient: %v", err)
	}

	nc, err := seedPiHealthClient(sqlDB, b)
	if err != nil {
		t.Fatalf("second seed: %v", err)
	}
	if nc != nil {
		t.Errorf("second seed returned credentials %+v, want nil", nc)
	}
	got := mustGetClient(t, sqlDB, "pi-health")
	if !reflect.DeepEqual(got.RedirectURIs, []string{b.RedirectURI}) {
		t.Errorf("RedirectURIs = %v, want [%s]", got.RedirectURIs, b.RedirectURI)
	}
	if got.BackchannelLogoutURI != b.BackchannelURI {
		t.Errorf("BackchannelLogoutURI = %q, want %q", got.BackchannelLogoutURI, b.BackchannelURI)
	}
	if got.ClientSecretHash != "rotated" {
		t.Errorf("ClientSecretHash = %q, want rotated (kept)", got.ClientSecretHash)
	}
}

func TestSeedPiHealthClientResyncKeepsBackchannelWhenEmpty(t *testing.T) {
	sqlDB := openTestDB(t)
	uri := "https://pi.example.ts.net/health/oauth/callback"
	bc := "http://pi-health:8084/health/api/auth/backchannel-logout"

	if nc, err := seedPiHealthClient(sqlDB, ClientURIs{RedirectURI: uri, BackchannelURI: bc}); err != nil || nc == nil {
		t.Fatalf("first seed: nc=%v err=%v", nc, err)
	}
	if nc, err := seedPiHealthClient(sqlDB, ClientURIs{RedirectURI: uri}); err != nil || nc != nil {
		t.Fatalf("second seed: nc=%v err=%v, want nil, nil", nc, err)
	}
	if got := mustGetClient(t, sqlDB, "pi-health"); got.BackchannelLogoutURI != bc {
		t.Errorf("BackchannelLogoutURI = %q, want %q (kept)", got.BackchannelLogoutURI, bc)
	}
}

func TestSeedPiHealthClientIdempotent(t *testing.T) {
	sqlDB := openTestDB(t)
	uris := ClientURIs{
		RedirectURI:    "https://pi.example.ts.net/health/oauth/callback",
		BackchannelURI: "http://pi-health:8084/health/api/auth/backchannel-logout",
	}

	if nc, err := seedPiHealthClient(sqlDB, uris); err != nil || nc == nil {
		t.Fatalf("first seed: nc=%v err=%v", nc, err)
	}
	first := mustGetClient(t, sqlDB, "pi-health")

	nc, err := seedPiHealthClient(sqlDB, uris)
	if err != nil {
		t.Fatalf("second seed: %v", err)
	}
	if nc != nil {
		t.Errorf("second seed returned credentials %+v, want nil", nc)
	}
	second := mustGetClient(t, sqlDB, "pi-health")
	if !reflect.DeepEqual(first, second) {
		t.Errorf("row changed on second seed: %+v -> %+v", first, second)
	}
	if n := countClients(t, sqlDB); n != 1 {
		t.Errorf("oauth_clients rows = %d, want 1", n)
	}
}

func TestEnsureInitializedPassesPiHealthURIs(t *testing.T) {
	sqlDB := openTestDB(t)
	dataDir := t.TempDir()
	none := ClientURIs{}
	portal := ClientURIs{RedirectURI: "https://pi.example.ts.net/claude/oauth/callback"}

	// The second pass changes the URIs, to check the re-sync at start.
	for _, host := range []string{"a", "b"} {
		health := ClientURIs{
			RedirectURI:    "https://" + host + ".example.ts.net/health/oauth/callback",
			BackchannelURI: "http://" + host + ":8084/health/api/auth/backchannel-logout",
		}
		if _, err := EnsureInitialized(dataDir, none, none, none, portal, health, none, sqlDB); err != nil {
			t.Fatalf("EnsureInitialized(%s): %v", host, err)
		}

		got := mustGetClient(t, sqlDB, "pi-health")
		if !reflect.DeepEqual(got.RedirectURIs, []string{health.RedirectURI}) {
			t.Errorf("pi-health RedirectURIs = %v, want [%s]", got.RedirectURIs, health.RedirectURI)
		}
		if got.BackchannelLogoutURI != health.BackchannelURI {
			t.Errorf("pi-health BackchannelLogoutURI = %q, want %q", got.BackchannelLogoutURI, health.BackchannelURI)
		}
		other := mustGetClient(t, sqlDB, "claude-portal")
		if !reflect.DeepEqual(other.RedirectURIs, []string{portal.RedirectURI}) {
			t.Errorf("claude-portal RedirectURIs = %v, want [%s]", other.RedirectURIs, portal.RedirectURI)
		}
		if other.BackchannelLogoutURI != "" {
			t.Errorf("claude-portal BackchannelLogoutURI = %q, want empty", other.BackchannelLogoutURI)
		}
	}
}

func TestEnsureInitializedSeedsAllClients(t *testing.T) {
	sqlDB := openTestDB(t)
	dataDir := t.TempDir()
	none := ClientURIs{}

	if _, err := EnsureInitialized(dataDir, none, none, none, none, none, none, sqlDB); err != nil {
		t.Fatalf("EnsureInitialized: %v", err)
	}
	ids := []string{"claude-mcp", "gamebacklog-web", "service-manager", "chore-chart", "claude-portal", "pi-health", "cloud-backup", "cloud-backup-device"}
	for _, id := range ids {
		c, err := db.GetOAuthClient(sqlDB, id)
		if err != nil {
			t.Fatalf("GetOAuthClient(%s): %v", id, err)
		}
		if c == nil {
			t.Errorf("client %s missing after EnsureInitialized", id)
			continue
		}
		if id == "claude-mcp" {
			if c.ClientSecret == "" {
				t.Errorf("claude-mcp ClientSecret = empty, want plaintext kept")
			}
		} else if c.ClientSecret != "" {
			t.Errorf("%s ClientSecret = %q, want empty (hash-only)", id, c.ClientSecret)
		}
	}
	if n := countClients(t, sqlDB); n != 8 {
		t.Errorf("oauth_clients rows = %d, want 8", n)
	}

	if _, err := EnsureInitialized(dataDir, none, none, none, none, none, none, sqlDB); err != nil {
		t.Fatalf("second EnsureInitialized: %v", err)
	}
	if n := countClients(t, sqlDB); n != 8 {
		t.Errorf("oauth_clients rows after second call = %d, want 8", n)
	}
}

// captureStdout runs fn with os.Stdout redirected to a pipe and returns what
// fn printed.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w
	fn()
	if err := w.Close(); err != nil {
		t.Fatalf("close pipe writer: %v", err)
	}
	os.Stdout = orig
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("read pipe: %v", err)
	}
	return string(out)
}

func TestEnsureInitializedClaudePortalMessages(t *testing.T) {
	sqlDB := openTestDB(t)
	dataDir := t.TempDir()
	none := ClientURIs{}

	first := captureStdout(t, func() {
		if _, err := EnsureInitialized(dataDir, none, none, none, none, none, none, sqlDB); err != nil {
			t.Fatalf("first EnsureInitialized: %v", err)
		}
	})
	if !strings.Contains(first, "Claude Portal OAuth client created (secret not printed)") {
		t.Errorf("first run stdout missing the claude-portal created message:\n%s", first)
	}

	second := captureStdout(t, func() {
		if _, err := EnsureInitialized(dataDir, none, none, none, none, none, none, sqlDB); err != nil {
			t.Fatalf("second EnsureInitialized: %v", err)
		}
	})
	if !strings.Contains(second, "Claude Portal OAuth client already exists") {
		t.Errorf("second run stdout missing the claude-portal already-exists message:\n%s", second)
	}
	if strings.Contains(second, "created (secret not printed)") {
		t.Errorf("second run stdout claims the claude-portal client was created:\n%s", second)
	}
}

// ─── cloud-backup clients ─────────────────────────────────────────────────────

const (
	cloudBackupDefaultRedirect = "http://localhost:8085/backup/oauth/callback"
	cloudBackupWebLabel        = "Cloud Backup web client (copy these into homelab-infra env/cloud-backup-server.env as OAUTH_CLIENT_SECRET)"
	cloudBackupDeviceLabel     = "Cloud Backup device client (copy these into homelab-infra env/cloud-backup-server.env as OAUTH_DEVICE_CLIENT_SECRET)"
)

func TestSeedCloudBackupClientCreates(t *testing.T) {
	sqlDB := openTestDB(t)
	uri := "https://pi.example.ts.net/backup/oauth/callback"
	bc := "http://cloud-backup-server:8085/backup/api/auth/backchannel-logout"

	nc, err := seedCloudBackupClient(sqlDB, ClientURIs{RedirectURI: uri, BackchannelURI: bc})
	if err != nil {
		t.Fatalf("seedCloudBackupClient: %v", err)
	}
	if nc == nil {
		t.Fatal("expected new credentials, got nil")
	}
	if nc.clientID != "cloud-backup" {
		t.Errorf("clientID = %q, want cloud-backup", nc.clientID)
	}
	if nc.label != cloudBackupWebLabel {
		t.Errorf("label = %q, want %q", nc.label, cloudBackupWebLabel)
	}
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(nc.clientSecret) {
		t.Errorf("clientSecret %q is not 64 lowercase hex chars", nc.clientSecret)
	}

	c := mustGetClient(t, sqlDB, "cloud-backup")
	if c.Audience != "cloud-backup" {
		t.Errorf("Audience = %q, want cloud-backup", c.Audience)
	}
	if c.Name != "Cloud Backup" {
		t.Errorf("Name = %q, want Cloud Backup", c.Name)
	}
	if !reflect.DeepEqual(c.RedirectURIs, []string{uri}) {
		t.Errorf("RedirectURIs = %v, want [%s]", c.RedirectURIs, uri)
	}
	if c.BackchannelLogoutURI != bc {
		t.Errorf("BackchannelLogoutURI = %q, want %q", c.BackchannelLogoutURI, bc)
	}
	if c.ClientSecretHash != sha256Hex(nc.clientSecret) {
		t.Errorf("ClientSecretHash = %q, want sha256 of the secret", c.ClientSecretHash)
	}
	if c.ClientSecret != "" {
		t.Errorf("stored ClientSecret = %q, want empty (hash-only)", c.ClientSecret)
	}
}

func TestSeedCloudBackupClientDefault(t *testing.T) {
	sqlDB := openTestDB(t)

	nc, err := seedCloudBackupClient(sqlDB, ClientURIs{})
	if err != nil {
		t.Fatalf("seedCloudBackupClient: %v", err)
	}
	if nc == nil {
		t.Fatal("expected new credentials, got nil")
	}
	c := mustGetClient(t, sqlDB, "cloud-backup")
	if !reflect.DeepEqual(c.RedirectURIs, []string{cloudBackupDefaultRedirect}) {
		t.Errorf("RedirectURIs = %v, want [%s]", c.RedirectURIs, cloudBackupDefaultRedirect)
	}
	if c.BackchannelLogoutURI != "" {
		t.Errorf("BackchannelLogoutURI = %q, want empty", c.BackchannelLogoutURI)
	}
}

func TestSeedCloudBackupClientResync(t *testing.T) {
	sqlDB := openTestDB(t)
	a := ClientURIs{
		RedirectURI:    "https://a.example.ts.net/backup/oauth/callback",
		BackchannelURI: "http://bc1:8085/backup/api/auth/backchannel-logout",
	}
	b := ClientURIs{
		RedirectURI:    "https://b.example.ts.net/backup/oauth/callback",
		BackchannelURI: "http://bc2:8085/backup/api/auth/backchannel-logout",
	}

	if nc, err := seedCloudBackupClient(sqlDB, a); err != nil || nc == nil {
		t.Fatalf("first seed: nc=%v err=%v", nc, err)
	}
	c := mustGetClient(t, sqlDB, "cloud-backup")
	c.ClientSecretHash = "rotated"
	if err := db.UpsertOAuthClient(sqlDB, c); err != nil {
		t.Fatalf("UpsertOAuthClient: %v", err)
	}

	nc, err := seedCloudBackupClient(sqlDB, b)
	if err != nil {
		t.Fatalf("second seed: %v", err)
	}
	if nc != nil {
		t.Errorf("second seed returned credentials %+v, want nil", nc)
	}
	got := mustGetClient(t, sqlDB, "cloud-backup")
	if !reflect.DeepEqual(got.RedirectURIs, []string{b.RedirectURI}) {
		t.Errorf("RedirectURIs = %v, want [%s]", got.RedirectURIs, b.RedirectURI)
	}
	if got.BackchannelLogoutURI != b.BackchannelURI {
		t.Errorf("BackchannelLogoutURI = %q, want %q", got.BackchannelLogoutURI, b.BackchannelURI)
	}
	if got.ClientSecretHash != "rotated" {
		t.Errorf("ClientSecretHash = %q, want rotated (kept)", got.ClientSecretHash)
	}
}

func TestSeedCloudBackupClientResyncKeepsBackchannelWhenEmpty(t *testing.T) {
	sqlDB := openTestDB(t)
	uri := "https://pi.example.ts.net/backup/oauth/callback"
	bc := "http://cloud-backup-server:8085/backup/api/auth/backchannel-logout"

	if nc, err := seedCloudBackupClient(sqlDB, ClientURIs{RedirectURI: uri, BackchannelURI: bc}); err != nil || nc == nil {
		t.Fatalf("first seed: nc=%v err=%v", nc, err)
	}
	if nc, err := seedCloudBackupClient(sqlDB, ClientURIs{RedirectURI: uri}); err != nil || nc != nil {
		t.Fatalf("second seed: nc=%v err=%v, want nil, nil", nc, err)
	}
	if got := mustGetClient(t, sqlDB, "cloud-backup"); got.BackchannelLogoutURI != bc {
		t.Errorf("BackchannelLogoutURI = %q, want %q (kept)", got.BackchannelLogoutURI, bc)
	}
}

func TestSeedCloudBackupClientIdempotent(t *testing.T) {
	sqlDB := openTestDB(t)
	uris := ClientURIs{
		RedirectURI:    "https://pi.example.ts.net/backup/oauth/callback",
		BackchannelURI: "http://cloud-backup-server:8085/backup/api/auth/backchannel-logout",
	}

	if nc, err := seedCloudBackupClient(sqlDB, uris); err != nil || nc == nil {
		t.Fatalf("first seed: nc=%v err=%v", nc, err)
	}
	first := mustGetClient(t, sqlDB, "cloud-backup")

	nc, err := seedCloudBackupClient(sqlDB, uris)
	if err != nil {
		t.Fatalf("second seed: %v", err)
	}
	if nc != nil {
		t.Errorf("second seed returned credentials %+v, want nil", nc)
	}
	second := mustGetClient(t, sqlDB, "cloud-backup")
	if !reflect.DeepEqual(first, second) {
		t.Errorf("row changed on second seed: %+v -> %+v", first, second)
	}
	if n := countClients(t, sqlDB); n != 1 {
		t.Errorf("oauth_clients rows = %d, want 1", n)
	}
}

func TestSeedCloudBackupDeviceClientCreates(t *testing.T) {
	sqlDB := openTestDB(t)
	uri := "https://pi.example.ts.net/backup/oauth/callback"
	bc := "http://cloud-backup-server:8085/backup/api/auth/backchannel-logout"

	nc, err := seedCloudBackupDeviceClient(sqlDB, ClientURIs{RedirectURI: uri, BackchannelURI: bc})
	if err != nil {
		t.Fatalf("seedCloudBackupDeviceClient: %v", err)
	}
	if nc == nil {
		t.Fatal("expected new credentials, got nil")
	}
	if nc.clientID != "cloud-backup-device" {
		t.Errorf("clientID = %q, want cloud-backup-device", nc.clientID)
	}
	if nc.label != cloudBackupDeviceLabel {
		t.Errorf("label = %q, want %q", nc.label, cloudBackupDeviceLabel)
	}
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(nc.clientSecret) {
		t.Errorf("clientSecret %q is not 64 lowercase hex chars", nc.clientSecret)
	}

	c := mustGetClient(t, sqlDB, "cloud-backup-device")
	if c.Audience != "cloud-backup" {
		t.Errorf("Audience = %q, want cloud-backup", c.Audience)
	}
	if c.Name != "Cloud Backup (desktop)" {
		t.Errorf("Name = %q, want Cloud Backup (desktop)", c.Name)
	}
	if !reflect.DeepEqual(c.RedirectURIs, []string{uri}) {
		t.Errorf("RedirectURIs = %v, want [%s]", c.RedirectURIs, uri)
	}
	if c.BackchannelLogoutURI != bc {
		t.Errorf("BackchannelLogoutURI = %q, want %q", c.BackchannelLogoutURI, bc)
	}
	if c.ClientSecretHash != sha256Hex(nc.clientSecret) {
		t.Errorf("ClientSecretHash = %q, want sha256 of the secret", c.ClientSecretHash)
	}
	if c.ClientSecret != "" {
		t.Errorf("stored ClientSecret = %q, want empty (hash-only)", c.ClientSecret)
	}
}

func TestSeedCloudBackupDeviceClientDefault(t *testing.T) {
	sqlDB := openTestDB(t)

	nc, err := seedCloudBackupDeviceClient(sqlDB, ClientURIs{})
	if err != nil {
		t.Fatalf("seedCloudBackupDeviceClient: %v", err)
	}
	if nc == nil {
		t.Fatal("expected new credentials, got nil")
	}
	c := mustGetClient(t, sqlDB, "cloud-backup-device")
	if !reflect.DeepEqual(c.RedirectURIs, []string{cloudBackupDefaultRedirect}) {
		t.Errorf("RedirectURIs = %v, want [%s]", c.RedirectURIs, cloudBackupDefaultRedirect)
	}
	if c.BackchannelLogoutURI != "" {
		t.Errorf("BackchannelLogoutURI = %q, want empty", c.BackchannelLogoutURI)
	}
}

func TestSeedCloudBackupDeviceClientResync(t *testing.T) {
	sqlDB := openTestDB(t)
	a := ClientURIs{
		RedirectURI:    "https://a.example.ts.net/backup/oauth/callback",
		BackchannelURI: "http://bc1:8085/backup/api/auth/backchannel-logout",
	}
	b := ClientURIs{
		RedirectURI:    "https://b.example.ts.net/backup/oauth/callback",
		BackchannelURI: "http://bc2:8085/backup/api/auth/backchannel-logout",
	}

	if nc, err := seedCloudBackupDeviceClient(sqlDB, a); err != nil || nc == nil {
		t.Fatalf("first seed: nc=%v err=%v", nc, err)
	}
	c := mustGetClient(t, sqlDB, "cloud-backup-device")
	c.ClientSecretHash = "rotated"
	if err := db.UpsertOAuthClient(sqlDB, c); err != nil {
		t.Fatalf("UpsertOAuthClient: %v", err)
	}

	nc, err := seedCloudBackupDeviceClient(sqlDB, b)
	if err != nil {
		t.Fatalf("second seed: %v", err)
	}
	if nc != nil {
		t.Errorf("second seed returned credentials %+v, want nil", nc)
	}
	got := mustGetClient(t, sqlDB, "cloud-backup-device")
	if !reflect.DeepEqual(got.RedirectURIs, []string{b.RedirectURI}) {
		t.Errorf("RedirectURIs = %v, want [%s]", got.RedirectURIs, b.RedirectURI)
	}
	if got.BackchannelLogoutURI != b.BackchannelURI {
		t.Errorf("BackchannelLogoutURI = %q, want %q", got.BackchannelLogoutURI, b.BackchannelURI)
	}
	if got.ClientSecretHash != "rotated" {
		t.Errorf("ClientSecretHash = %q, want rotated (kept)", got.ClientSecretHash)
	}
}

func TestSeedCloudBackupDeviceClientResyncKeepsBackchannelWhenEmpty(t *testing.T) {
	sqlDB := openTestDB(t)
	uri := "https://pi.example.ts.net/backup/oauth/callback"
	bc := "http://cloud-backup-server:8085/backup/api/auth/backchannel-logout"

	if nc, err := seedCloudBackupDeviceClient(sqlDB, ClientURIs{RedirectURI: uri, BackchannelURI: bc}); err != nil || nc == nil {
		t.Fatalf("first seed: nc=%v err=%v", nc, err)
	}
	if nc, err := seedCloudBackupDeviceClient(sqlDB, ClientURIs{RedirectURI: uri}); err != nil || nc != nil {
		t.Fatalf("second seed: nc=%v err=%v, want nil, nil", nc, err)
	}
	if got := mustGetClient(t, sqlDB, "cloud-backup-device"); got.BackchannelLogoutURI != bc {
		t.Errorf("BackchannelLogoutURI = %q, want %q (kept)", got.BackchannelLogoutURI, bc)
	}
}

func TestSeedCloudBackupDeviceClientIdempotent(t *testing.T) {
	sqlDB := openTestDB(t)
	uris := ClientURIs{
		RedirectURI:    "https://pi.example.ts.net/backup/oauth/callback",
		BackchannelURI: "http://cloud-backup-server:8085/backup/api/auth/backchannel-logout",
	}

	if nc, err := seedCloudBackupDeviceClient(sqlDB, uris); err != nil || nc == nil {
		t.Fatalf("first seed: nc=%v err=%v", nc, err)
	}
	first := mustGetClient(t, sqlDB, "cloud-backup-device")

	nc, err := seedCloudBackupDeviceClient(sqlDB, uris)
	if err != nil {
		t.Fatalf("second seed: %v", err)
	}
	if nc != nil {
		t.Errorf("second seed returned credentials %+v, want nil", nc)
	}
	second := mustGetClient(t, sqlDB, "cloud-backup-device")
	if !reflect.DeepEqual(first, second) {
		t.Errorf("row changed on second seed: %+v -> %+v", first, second)
	}
	if n := countClients(t, sqlDB); n != 1 {
		t.Errorf("oauth_clients rows = %d, want 1", n)
	}
}

func TestEnsureInitializedPassesCloudBackupURIs(t *testing.T) {
	sqlDB := openTestDB(t)
	dataDir := t.TempDir()
	none := ClientURIs{}

	for _, host := range []string{"a", "b"} {
		cb := ClientURIs{
			RedirectURI:    "https://" + host + ".example.ts.net/backup/oauth/callback",
			BackchannelURI: "http://" + host + ":8085/backup/api/auth/backchannel-logout",
		}
		if _, err := EnsureInitialized(dataDir, none, none, none, none, none, cb, sqlDB); err != nil {
			t.Fatalf("EnsureInitialized(%s): %v", host, err)
		}
		for _, id := range []string{"cloud-backup", "cloud-backup-device"} {
			got := mustGetClient(t, sqlDB, id)
			if !reflect.DeepEqual(got.RedirectURIs, []string{cb.RedirectURI}) {
				t.Errorf("%s RedirectURIs = %v, want [%s]", id, got.RedirectURIs, cb.RedirectURI)
			}
			if got.BackchannelLogoutURI != cb.BackchannelURI {
				t.Errorf("%s BackchannelLogoutURI = %q, want %q", id, got.BackchannelLogoutURI, cb.BackchannelURI)
			}
		}
	}
}
