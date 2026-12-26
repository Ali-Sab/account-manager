package keys

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"account-manager/internal/auth"
)

func TestGenerateAndLoad(t *testing.T) {
	dir := t.TempDir()
	kp, err := Generate(dir)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if kp.Private == nil || kp.Public == nil {
		t.Fatal("Generate returned nil keys")
	}

	// Load should return identical public key modulus.
	kp2, err := Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if kp2.Public.N.Cmp(kp.Public.N) != 0 {
		t.Error("loaded public key does not match generated key")
	}
}

func TestGenerate_Idempotent(t *testing.T) {
	dir := t.TempDir()
	if _, err := Generate(dir); err != nil {
		t.Fatalf("first Generate: %v", err)
	}
	// Second Generate should overwrite without error.
	if _, err := Generate(dir); err != nil {
		t.Fatalf("second Generate: %v", err)
	}
}

func TestLoad_MissingFiles(t *testing.T) {
	dir := t.TempDir()
	if _, err := Load(dir); err == nil {
		t.Error("expected error loading from empty dir")
	}
}

func TestJWKS_Shape(t *testing.T) {
	dir := t.TempDir()
	kp, _ := Generate(dir)
	jwks := kp.JWKS()

	keysSlice, ok := jwks["keys"].([]map[string]any)
	if !ok || len(keysSlice) == 0 {
		t.Fatal("JWKS missing keys array")
	}
	k := keysSlice[0]
	for _, field := range []string{"kty", "use", "alg", "kid", "n", "e"} {
		if v, ok := k[field]; !ok || v == "" {
			t.Errorf("JWKS key missing field %q", field)
		}
	}
	if k["kty"] != "RSA" {
		t.Errorf("expected kty=RSA, got %v", k["kty"])
	}
	if k["use"] != "sig" {
		t.Errorf("expected use=sig, got %v", k["use"])
	}
	if k["alg"] != "RS256" {
		t.Errorf("expected alg=RS256, got %v", k["alg"])
	}
}

func TestPrivateKeyPermissions(t *testing.T) {
	dir := t.TempDir()
	if _, err := Generate(dir); err != nil {
		t.Fatalf("Generate: %v", err)
	}
	info, err := os.Stat(dir + "/keys/private.pem")
	if err != nil {
		t.Fatalf("stat private.pem: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Errorf("private.pem has permissions %v, want 0600", info.Mode().Perm())
	}
}

func ring(t *testing.T, kp *KeyPair) []auth.VerificationKey {
	t.Helper()
	pubs := kp.PublicKeys()
	out := make([]auth.VerificationKey, 0, len(pubs))
	for _, p := range pubs {
		out = append(out, auth.VerificationKey{KID: p.KID, Public: p.Key})
	}
	return out
}

func TestJWKS_DefaultKID(t *testing.T) {
	dir := t.TempDir()
	kp, err := Generate(dir)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if kp.ActiveKID() != DefaultKID {
		t.Errorf("ActiveKID = %q, want %q", kp.ActiveKID(), DefaultKID)
	}
	keysSlice := kp.JWKS()["keys"].([]map[string]any)
	if len(keysSlice) != 1 || keysSlice[0]["kid"] != DefaultKID {
		t.Errorf("JWKS keys = %v", keysSlice)
	}
}

func TestRotate_DropsOldKey(t *testing.T) {
	dir := t.TempDir()
	oldKP, err := Generate(dir)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	issuer := "http://localhost:3001"
	oldToken, err := auth.SignToken(oldKP.Private, issuer, "alice", "account-manager", time.Hour, oldKP.ActiveKID())
	if err != nil {
		t.Fatalf("SignToken: %v", err)
	}
	newKP, err := Rotate(dir, false)
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if newKP.ActiveKID() == oldKP.ActiveKID() {
		t.Error("rotation must generate a new kid")
	}
	keysSlice := newKP.JWKS()["keys"].([]map[string]any)
	if len(keysSlice) != 1 || keysSlice[0]["kid"] != newKP.ActiveKID() {
		t.Errorf("JWKS after drop = %v", keysSlice)
	}
	if _, err := auth.VerifyAccessAny(ring(t, newKP), issuer, oldToken); err == nil {
		t.Error("old token must be rejected after rotation drops the old key")
	}
	newToken, err := auth.SignToken(newKP.Private, issuer, "alice", "account-manager", time.Hour, newKP.ActiveKID())
	if err != nil {
		t.Fatalf("SignToken: %v", err)
	}
	if _, err := auth.VerifyAccessAny(ring(t, newKP), issuer, newToken); err != nil {
		t.Errorf("new token rejected: %v", err)
	}
}

func TestRotate_KeepOldOverlap(t *testing.T) {
	dir := t.TempDir()
	oldKP, err := Generate(dir)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	issuer := "http://localhost:3001"
	oldToken, err := auth.SignToken(oldKP.Private, issuer, "alice", "account-manager", time.Hour, oldKP.ActiveKID())
	if err != nil {
		t.Fatalf("SignToken: %v", err)
	}
	newKP, err := Rotate(dir, true)
	if err != nil {
		t.Fatalf("Rotate keep-old: %v", err)
	}
	keysSlice := newKP.JWKS()["keys"].([]map[string]any)
	if len(keysSlice) != 2 {
		t.Fatalf("JWKS after keep-old has %d keys, want 2", len(keysSlice))
	}
	kids := map[string]bool{}
	for _, k := range keysSlice {
		kids[k["kid"].(string)] = true
	}
	if !kids[oldKP.ActiveKID()] || !kids[newKP.ActiveKID()] {
		t.Errorf("JWKS kids = %v, want %q and %q", kids, oldKP.ActiveKID(), newKP.ActiveKID())
	}
	// Old token verifies during the overlap.
	if _, err := auth.VerifyAccessAny(ring(t, newKP), issuer, oldToken); err != nil {
		t.Errorf("old token rejected during overlap: %v", err)
	}
	// New token signs with the active kid and verifies.
	newToken, err := auth.SignToken(newKP.Private, issuer, "alice", "account-manager", time.Hour, newKP.ActiveKID())
	if err != nil {
		t.Fatalf("SignToken: %v", err)
	}
	kid, ok := tokenHeaderKID(t, newToken)
	if !ok || kid != newKP.ActiveKID() {
		t.Errorf("new token kid = %q, want %q", kid, newKP.ActiveKID())
	}
	if _, err := auth.VerifyAccessAny(ring(t, newKP), issuer, newToken); err != nil {
		t.Errorf("new token rejected: %v", err)
	}
	// Dropping retired keys kills the old token.
	if err := DropRetired(dir); err != nil {
		t.Fatalf("DropRetired: %v", err)
	}
	after, err := Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if _, err := auth.VerifyAccessAny(ring(t, after), issuer, oldToken); err == nil {
		t.Error("old token must be rejected after retired keys are dropped")
	}
	if len(after.JWKS()["keys"].([]map[string]any)) != 1 {
		t.Error("JWKS should list only the active key after DropRetired")
	}
}

func TestTokenHeaderKID(t *testing.T) {
	dir := t.TempDir()
	kp, _ := Generate(dir)
	tok, err := auth.SignToken(kp.Private, "http://localhost:3001", "alice", "account-manager", time.Hour, kp.ActiveKID())
	if err != nil {
		t.Fatalf("SignToken: %v", err)
	}
	if kid, ok := tokenHeaderKID(t, tok); !ok || kid != DefaultKID {
		t.Errorf("kid = %q ok=%v, want %q", kid, ok, DefaultKID)
	}
}

func tokenHeaderKID(t *testing.T, token string) (string, bool) {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", false
	}
	var h struct {
		KID string `json:"kid"`
	}
	if err := json.Unmarshal(raw, &h); err != nil {
		return "", false
	}
	return h.KID, h.KID != ""
}

func TestWriteActive_TightensPermissionsOnOverwrite(t *testing.T) {
	dir := t.TempDir()
	if _, err := Generate(dir); err != nil {
		t.Fatalf("Generate: %v", err)
	}
	keysDir := dir + "/keys"
	if err := os.Chmod(keysDir+"/private.pem", 0644); err != nil {
		t.Fatalf("chmod private.pem: %v", err)
	}
	if _, err := Generate(dir); err != nil {
		t.Fatalf("second Generate: %v", err)
	}
	info, err := os.Stat(keysDir + "/private.pem")
	if err != nil {
		t.Fatalf("stat private.pem: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Errorf("private.pem permissions = %v, want 0600 after overwrite", info.Mode().Perm())
	}
	for _, name := range []string{"public.pem", "kid"} {
		info, err := os.Stat(keysDir + "/" + name)
		if err != nil {
			t.Fatalf("stat %s: %v", name, err)
		}
		if info.Mode().Perm() != 0644 {
			t.Errorf("%s permissions = %v, want 0644", name, info.Mode().Perm())
		}
	}
}

func TestRotate_RetiredKidNeverCollidesWithActive(t *testing.T) {
	dir := t.TempDir()
	first, err := Generate(dir)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	second, err := Rotate(dir, true)
	if err != nil {
		t.Fatalf("Rotate keep-old: %v", err)
	}
	third, err := Rotate(dir, true)
	if err != nil {
		t.Fatalf("second Rotate keep-old: %v", err)
	}
	kids := map[string]bool{}
	for _, k := range third.JWKS()["keys"].([]map[string]any) {
		id := k["kid"].(string)
		if kids[id] {
			t.Fatalf("duplicate kid %q in JWKS", id)
		}
		kids[id] = true
	}
	for _, want := range []string{first.ActiveKID(), second.ActiveKID(), third.ActiveKID()} {
		if !kids[want] {
			t.Errorf("JWKS missing kid %q: %v", want, kids)
		}
	}
	// A stale retired file for the active kid is ignored on load.
	if err := os.WriteFile(dir+"/keys/retired/"+third.ActiveKID()+".pem", []byte("stale"), 0644); err != nil {
		t.Fatalf("write stale retired file: %v", err)
	}
	loaded, err := Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	seen := map[string]int{}
	for _, k := range loaded.JWKS()["keys"].([]map[string]any) {
		seen[k["kid"].(string)]++
	}
	if seen[third.ActiveKID()] != 1 {
		t.Errorf("active kid appears %d times: %v", seen[third.ActiveKID()], seen)
	}

	// Generate again with the default kid removes a stale retired file for it.
	genDir := t.TempDir()
	if _, err := Generate(genDir); err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if _, err := Rotate(genDir, true); err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if _, err := Generate(genDir); err != nil {
		t.Fatalf("re-Generate: %v", err)
	}
	if _, err := os.Stat(genDir + "/keys/retired/" + DefaultKID + ".pem"); !os.IsNotExist(err) {
		t.Errorf("stale retired default kid should be removed, stat err = %v", err)
	}
	reloaded, err := Load(genDir)
	if err != nil {
		t.Fatalf("Load after re-Generate: %v", err)
	}
	if n := len(reloaded.JWKS()["keys"].([]map[string]any)); n != 1 {
		t.Errorf("JWKS keys after re-Generate = %d, want 1", n)
	}
}

func TestReloadIfChanged(t *testing.T) {
	dir := t.TempDir()
	kp, err := Generate(dir)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if same, changed := kp.ReloadIfChanged(); changed || same.ActiveKID() != kp.ActiveKID() {
		t.Fatalf("unchanged files should not reload: changed=%v", changed)
	}
	next, err := Rotate(dir, false)
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	fresh, changed := kp.ReloadIfChanged()
	if !changed {
		t.Fatal("expected reload after rotation")
	}
	if fresh.ActiveKID() != next.ActiveKID() {
		t.Errorf("reloaded kid = %q, want %q", fresh.ActiveKID(), next.ActiveKID())
	}
	if fresh.Private == nil || fresh.Private.N.Cmp(next.Private.N) != 0 {
		t.Error("reloaded private key does not match the rotated key")
	}
}
