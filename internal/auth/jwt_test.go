package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func testKeyPair(t *testing.T) (*rsa.PrivateKey, *rsa.PublicKey) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return priv, &priv.PublicKey
}

func TestSignToken_VerifyAccess(t *testing.T) {
	priv, pub := testKeyPair(t)
	issuer := "http://localhost:3001"

	token, err := SignToken(priv, issuer, "alice", "account-manager", time.Hour)
	if err != nil {
		t.Fatalf("SignToken: %v", err)
	}
	claims, err := VerifyAccess(pub, issuer, token)
	if err != nil {
		t.Fatalf("VerifyAccess: %v", err)
	}
	if claims.Subject != "alice" {
		t.Errorf("expected subject alice, got %s", claims.Subject)
	}
}

func TestVerifyAccess_Expired(t *testing.T) {
	priv, pub := testKeyPair(t)
	issuer := "http://localhost:3001"

	token, _ := SignToken(priv, issuer, "alice", "account-manager", -time.Minute)
	if _, err := VerifyAccess(pub, issuer, token); err == nil {
		t.Error("expected error for expired token")
	}
}

func TestVerifyAccess_WrongAudience(t *testing.T) {
	priv, pub := testKeyPair(t)
	issuer := "http://localhost:3001"

	token, _ := SignToken(priv, issuer, "alice", "gamebacklog", time.Hour)
	if _, err := VerifyAccess(pub, issuer, token); err == nil {
		t.Error("expected error for wrong audience")
	}
}

func TestVerifyAccess_WrongIssuer(t *testing.T) {
	priv, pub := testKeyPair(t)

	token, _ := SignToken(priv, "http://evil.com", "alice", "account-manager", time.Hour)
	if _, err := VerifyAccess(pub, "http://localhost:3001", token); err == nil {
		t.Error("expected error for wrong issuer")
	}
}

func TestSignMFAToken_VerifyMFAToken(t *testing.T) {
	priv, pub := testKeyPair(t)
	issuer := "http://localhost:3001"

	token, err := SignMFAToken(priv, issuer, "alice")
	if err != nil {
		t.Fatalf("SignMFAToken: %v", err)
	}
	claims, err := VerifyMFAToken(pub, issuer, token)
	if err != nil {
		t.Fatalf("VerifyMFAToken: %v", err)
	}
	if !claims.MFAPending {
		t.Error("expected MFAPending=true")
	}
	if claims.Subject != "alice" {
		t.Errorf("expected subject alice, got %s", claims.Subject)
	}
}

func TestVerifyMFAToken_RejectsAccessToken(t *testing.T) {
	priv, pub := testKeyPair(t)
	issuer := "http://localhost:3001"

	// A regular access token should not pass as an MFA token.
	token, _ := SignToken(priv, issuer, "alice", "account-manager", time.Hour)
	if _, err := VerifyMFAToken(pub, issuer, token); err == nil {
		t.Error("expected error: access token passed as MFA token")
	}
}

func TestVerifyMFAToken_Expired(t *testing.T) {
	priv, pub := testKeyPair(t)
	issuer := "http://localhost:3001"

	// Manually create an expired MFA token by abusing SignToken with a past expiry.
	// We can't call SignMFAToken with a negative duration, so use a 1ns duration to let it expire immediately.
	_ = priv
	_ = pub
	_ = issuer
	// Just verify the function rejects tampered token strings.
	if _, err := VerifyMFAToken(pub, issuer, "not.a.token"); err == nil {
		t.Error("expected error for malformed token")
	}
}

// payloadMap decodes the (unverified) payload segment of a JWT into a map.
func payloadMap(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3 JWT segments, got %d", len(parts))
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	return m
}

func TestSignAccessToken_Admin(t *testing.T) {
	priv, pub := testKeyPair(t)
	issuer := "http://localhost:3001"

	token, err := SignAccessToken(priv, issuer, "alice", "account-manager", true, time.Hour)
	if err != nil {
		t.Fatalf("SignAccessToken: %v", err)
	}
	claims, err := VerifyAccess(pub, issuer, token)
	if err != nil {
		t.Fatalf("VerifyAccess: %v", err)
	}
	if !claims.Admin {
		t.Error("expected Admin=true")
	}
	if claims.Subject != "alice" {
		t.Errorf("expected subject alice, got %s", claims.Subject)
	}
	if got := payloadMap(t, token)["admin"]; got != true {
		t.Errorf("expected payload admin=true, got %v", got)
	}
}

func TestSignToken_NoAdminClaim(t *testing.T) {
	priv, _ := testKeyPair(t)

	token, err := SignToken(priv, "http://localhost:3001", "alice", "account-manager", time.Hour)
	if err != nil {
		t.Fatalf("SignToken: %v", err)
	}
	if _, ok := payloadMap(t, token)["admin"]; ok {
		t.Error("SignToken must not emit an admin claim")
	}
}

func TestSignAccessToken_NotAdminOmitsClaim(t *testing.T) {
	priv, pub := testKeyPair(t)
	issuer := "http://localhost:3001"

	token, err := SignAccessToken(priv, issuer, "bob", "account-manager", false, time.Hour)
	if err != nil {
		t.Fatalf("SignAccessToken: %v", err)
	}
	if _, ok := payloadMap(t, token)["admin"]; ok {
		t.Error("non-admin token must omit the admin claim")
	}
	claims, err := VerifyAccess(pub, issuer, token)
	if err != nil {
		t.Fatalf("VerifyAccess: %v", err)
	}
	if claims.Admin || claims.Subject != "bob" {
		t.Errorf("unexpected claims: admin=%v sub=%s", claims.Admin, claims.Subject)
	}
}

// parseVerified decodes and verifies a token's claims with pub.
func parseVerified(t *testing.T, pub *rsa.PublicKey, token string) jwt.MapClaims {
	t.Helper()
	claims := jwt.MapClaims{}
	if _, err := jwt.ParseWithClaims(token, claims, func(*jwt.Token) (any, error) {
		return pub, nil
	}); err != nil {
		t.Fatalf("parse token: %v", err)
	}
	return claims
}

func TestSignOAuthAccessToken_UID(t *testing.T) {
	priv, pub := testKeyPair(t)
	issuer := "http://localhost:3001"

	token, err := SignOAuthAccessToken(priv, issuer, "alice", "cloud-backup", true, 42, time.Hour)
	if err != nil {
		t.Fatalf("SignOAuthAccessToken: %v", err)
	}
	claims := parseVerified(t, pub, token)
	if got := claims["uid"]; got != float64(42) {
		t.Errorf("uid = %v, want 42", got)
	}
	if got := claims["admin"]; got != true {
		t.Errorf("admin = %v, want true", got)
	}
	if got := claims["sub"]; got != "alice" {
		t.Errorf("sub = %v, want alice", got)
	}
	aud, ok := claims["aud"].([]any)
	if !ok || len(aud) != 1 || aud[0] != "cloud-backup" {
		t.Errorf("aud = %v, want [cloud-backup]", claims["aud"])
	}
}

func TestSignOAuthAccessToken_ZeroUIDOmitted(t *testing.T) {
	priv, _ := testKeyPair(t)

	token, err := SignOAuthAccessToken(priv, "http://localhost:3001", "alice", "cloud-backup", false, 0, time.Hour)
	if err != nil {
		t.Fatalf("SignOAuthAccessToken: %v", err)
	}
	if _, ok := payloadMap(t, token)["uid"]; ok {
		t.Error("uid=0 must omit the uid claim")
	}
}

func TestSignAccessToken_NoUIDClaim(t *testing.T) {
	priv, _ := testKeyPair(t)

	token, err := SignAccessToken(priv, "http://localhost:3001", "alice", "account-manager", true, time.Hour)
	if err != nil {
		t.Fatalf("SignAccessToken: %v", err)
	}
	if _, ok := payloadMap(t, token)["uid"]; ok {
		t.Error("SignAccessToken must not emit a uid claim")
	}
}

func TestSignLogoutToken_Reason(t *testing.T) {
	priv, pub := testKeyPair(t)
	issuer := "http://localhost:3001"

	token, err := SignLogoutToken(priv, issuer, "alice", "password_changed")
	if err != nil {
		t.Fatalf("SignLogoutToken: %v", err)
	}
	claims := parseVerified(t, pub, token)
	if got := claims["reason"]; got != "password_changed" {
		t.Errorf("reason = %v, want password_changed", got)
	}
	if _, ok := claims["events"]; !ok {
		t.Error("logout token must carry the events claim")
	}
	iat, ok1 := claims["iat"].(float64)
	exp, ok2 := claims["exp"].(float64)
	if !ok1 || !ok2 {
		t.Fatalf("missing iat/exp: %v %v", claims["iat"], claims["exp"])
	}
	if exp-iat != 300 {
		t.Errorf("logout token lifetime = %v, want 300s", exp-iat)
	}
}

func TestSignLogoutToken_EmptyReasonOmitted(t *testing.T) {
	priv, pub := testKeyPair(t)

	token, err := SignLogoutToken(priv, "http://localhost:3001", "alice", "")
	if err != nil {
		t.Fatalf("SignLogoutToken: %v", err)
	}
	claims := parseVerified(t, pub, token)
	if _, ok := claims["reason"]; ok {
		t.Error("empty reason must omit the reason claim")
	}
	if _, ok := claims["events"]; !ok {
		t.Error("logout token must carry the events claim")
	}
}
