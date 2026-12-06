package config

import "testing"

func TestLoad_CloudBackupDefaults(t *testing.T) {
	t.Setenv("CLOUD_BACKUP_REDIRECT_URI", "")
	t.Setenv("CLOUD_BACKUP_BACKCHANNEL_URI", "")

	cfg := Load()
	if got, want := cfg.CloudBackupRedirect, "http://localhost:8085/backup/oauth/callback"; got != want {
		t.Errorf("CloudBackupRedirect = %q, want %q", got, want)
	}
	if cfg.CloudBackupBackchannelURI != "" {
		t.Errorf("CloudBackupBackchannelURI = %q, want empty", cfg.CloudBackupBackchannelURI)
	}
}

func TestLoad_CloudBackupEnvOverride(t *testing.T) {
	redirect := "https://pi.example.ts.net/backup/oauth/callback"
	backchannel := "http://cloud-backup-server:8085/backup/api/auth/backchannel-logout"
	t.Setenv("CLOUD_BACKUP_REDIRECT_URI", redirect)
	t.Setenv("CLOUD_BACKUP_BACKCHANNEL_URI", backchannel)

	cfg := Load()
	if cfg.CloudBackupRedirect != redirect {
		t.Errorf("CloudBackupRedirect = %q, want %q", cfg.CloudBackupRedirect, redirect)
	}
	if cfg.CloudBackupBackchannelURI != backchannel {
		t.Errorf("CloudBackupBackchannelURI = %q, want %q", cfg.CloudBackupBackchannelURI, backchannel)
	}
}
