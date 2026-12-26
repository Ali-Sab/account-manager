package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"account-manager/internal/config"
	"account-manager/internal/db"
	"account-manager/internal/keys"
)

func newCLITestConfig(t *testing.T) *config.Config {
	t.Helper()
	dir := t.TempDir()
	if _, err := keys.Generate(dir); err != nil {
		t.Fatalf("keys.Generate: %v", err)
	}
	cfg := &config.Config{
		DataDir: dir,
		DBPath:  filepath.Join(dir, "account-manager.db"),
	}
	sqlDB, err := db.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	sqlDB.Close()
	return cfg
}

func seedCLIRows(t *testing.T, cfg *config.Config) {
	t.Helper()
	sqlDB, err := db.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	defer sqlDB.Close()
	future := time.Now().Add(time.Hour).UnixMilli()
	if err := db.SaveRefreshToken(sqlDB, "sess1", future, "alice"); err != nil {
		t.Fatalf("SaveRefreshToken: %v", err)
	}
	if err := db.SaveOAuthRefreshToken(sqlDB, "refresh1", "chore-chart", future, "alice"); err != nil {
		t.Fatalf("SaveOAuthRefreshToken: %v", err)
	}
	if err := db.SaveOAuthAuthCode(sqlDB, "code1", "chore-chart", "https://ali.example/cb", "", "", future, "alice"); err != nil {
		t.Fatalf("SaveOAuthAuthCode: %v", err)
	}
	if err := db.UpsertOAuthGrant(sqlDB, "alice", "chore-chart", true, time.Now().UnixMilli()); err != nil {
		t.Fatalf("UpsertOAuthGrant: %v", err)
	}
}

func countTable(t *testing.T, cfg *config.Config, table string) int {
	t.Helper()
	sqlDB, err := db.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	defer sqlDB.Close()
	var n int
	if err := sqlDB.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&n); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return n
}

func TestRotateKeys_Help(t *testing.T) {
	cfg := newCLITestConfig(t)
	for _, flag := range []string{"--help", "-h"} {
		var out, errOut bytes.Buffer
		if code := runRotateKeys(cfg, []string{flag}, &out, &errOut); code != 0 {
			t.Fatalf("%s: exit code %d, stderr %s", flag, code, errOut.String())
		}
		if !strings.Contains(out.String(), "usage: account-manager rotate-keys") {
			t.Errorf("%s: usage not printed: %q", flag, out.String())
		}
	}
	kp, err := keys.Load(cfg.DataDir)
	if err != nil {
		t.Fatalf("keys.Load: %v", err)
	}
	if kp.ActiveKID() != keys.DefaultKID {
		t.Errorf("help rotated the key: %s", kp.ActiveKID())
	}
}

func TestRotateKeys_UnknownFlagRejected(t *testing.T) {
	cfg := newCLITestConfig(t)
	seedCLIRows(t, cfg)
	var out, errOut bytes.Buffer
	if code := runRotateKeys(cfg, []string{"--bogus"}, &out, &errOut); code != 2 {
		t.Fatalf("want exit code 2, got %d (stdout %q, stderr %q)", code, out.String(), errOut.String())
	}
	if !strings.Contains(errOut.String(), "unknown argument") {
		t.Errorf("unknown argument not reported: %q", errOut.String())
	}
	if !strings.Contains(errOut.String(), "usage: account-manager rotate-keys") {
		t.Errorf("usage not printed: %q", errOut.String())
	}
	kp, err := keys.Load(cfg.DataDir)
	if err != nil {
		t.Fatalf("keys.Load: %v", err)
	}
	if kp.ActiveKID() != keys.DefaultKID {
		t.Errorf("unknown flag rotated the key: %s", kp.ActiveKID())
	}
	if countTable(t, cfg, "refresh_tokens") != 1 {
		t.Error("unknown flag cleared sessions")
	}
}

func TestRotateKeys_DefaultDropsOldClearsAllAndGrants(t *testing.T) {
	cfg := newCLITestConfig(t)
	seedCLIRows(t, cfg)
	var out, errOut bytes.Buffer
	if code := runRotateKeys(cfg, nil, &out, &errOut); code != 0 {
		t.Fatalf("exit code %d, stderr %s", code, errOut.String())
	}
	text := out.String()
	if !strings.Contains(text, "Rotated signing key to kid") {
		t.Errorf("summary missing kid: %q", text)
	}
	if !strings.Contains(text, "1 OAuth grant(s)") {
		t.Errorf("summary missing grant count: %q", text)
	}
	kp, err := keys.Load(cfg.DataDir)
	if err != nil {
		t.Fatalf("keys.Load: %v", err)
	}
	if kp.ActiveKID() == keys.DefaultKID {
		t.Error("active kid did not change")
	}
	if len(kp.Retired) != 0 || len(kp.PublicKeys()) != 1 {
		t.Errorf("old key was not dropped: %d keys", len(kp.PublicKeys()))
	}
	for _, table := range []string{"refresh_tokens", "oauth_refresh_tokens", "oauth_auth_codes", "oauth_grants"} {
		if n := countTable(t, cfg, table); n != 0 {
			t.Errorf("%s still has %d row(s)", table, n)
		}
	}
}

func TestRotateKeys_KeepOldKeepsKeyButStillClearsGrants(t *testing.T) {
	cfg := newCLITestConfig(t)
	seedCLIRows(t, cfg)
	before, err := keys.Load(cfg.DataDir)
	if err != nil {
		t.Fatalf("keys.Load: %v", err)
	}
	var out, errOut bytes.Buffer
	if code := runRotateKeys(cfg, []string{"--keep-old"}, &out, &errOut); code != 0 {
		t.Fatalf("exit code %d, stderr %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "keep-old=true") {
		t.Errorf("summary missing keep-old: %q", out.String())
	}
	kp, err := keys.Load(cfg.DataDir)
	if err != nil {
		t.Fatalf("keys.Load: %v", err)
	}
	if kp.ActiveKID() == before.ActiveKID() {
		t.Error("active kid did not change")
	}
	if len(kp.Retired) != 1 || kp.Retired[0].KID != before.ActiveKID() {
		t.Errorf("old key was not retired: %+v", kp.Retired)
	}
	for _, table := range []string{"refresh_tokens", "oauth_refresh_tokens", "oauth_auth_codes", "oauth_grants"} {
		if n := countTable(t, cfg, table); n != 0 {
			t.Errorf("%s still has %d row(s)", table, n)
		}
	}
}
