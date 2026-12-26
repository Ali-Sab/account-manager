package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// DefaultKID is the key id carried by tokens when the caller does not pass one.
const DefaultKID = "account-manager-key"

// VerificationKey is one key in the server's key ring. KID must match the
// token's kid header; tokens without a kid are tried against every key.
type VerificationKey struct {
	KID    string
	Public *rsa.PublicKey
}

func setKID(t *jwt.Token, kid []string) {
	id := DefaultKID
	if len(kid) > 0 && kid[0] != "" {
		id = kid[0]
	}
	t.Header["kid"] = id
}

type Claims struct {
	jwt.RegisteredClaims
	MFAPending bool `json:"mfaPending,omitempty"`
	// Set by SignAccessToken when admin is true; omitted otherwise.
	Admin bool `json:"admin,omitempty"`
	// UID is users.id, set only by SignOAuthAccessToken; omitted when zero.
	// users.id is AUTOINCREMENT and never reused, so cloud-backup can key
	// accounts by it even if a username is reused.
	UID int64 `json:"uid,omitempty"`
}

// SignOAuthAccessToken issues an RS256 OAuth access token like SignAccessToken
// and carries uid (users.id); cloud-backup keys accounts by uid because
// usernames can be reused.
func SignOAuthAccessToken(priv *rsa.PrivateKey, issuer, sub, audience string, admin bool, uid int64, duration time.Duration, kid ...string) (string, error) {
	now := time.Now()
	claims := Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   sub,
			Audience:  jwt.ClaimStrings{audience},
			Issuer:    issuer,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(duration)),
		},
		Admin: admin,
		UID:   uid,
	}
	t := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	setKID(t, kid)
	return t.SignedString(priv)
}

// SignAccessToken issues an RS256 JWT like SignToken and sets the admin claim when admin is true.
func SignAccessToken(priv *rsa.PrivateKey, issuer, sub, audience string, admin bool, duration time.Duration, kid ...string) (string, error) {
	now := time.Now()
	claims := Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   sub,
			Audience:  jwt.ClaimStrings{audience},
			Issuer:    issuer,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(duration)),
		},
		Admin: admin,
	}
	t := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	setKID(t, kid)
	return t.SignedString(priv)
}

// SignToken issues an RS256 JWT. duration is a Go time.Duration (e.g. time.Hour).
func SignToken(priv *rsa.PrivateKey, issuer, sub, audience string, duration time.Duration, kid ...string) (string, error) {
	return SignAccessToken(priv, issuer, sub, audience, false, duration, kid...)
}

// VerifyAccess validates a token for the account-manager audience.
func VerifyAccess(pub *rsa.PublicKey, issuer, tokenStr string) (*Claims, error) {
	return parseToken(pub, issuer, "account-manager", tokenStr)
}

// SignMFAToken issues a short-lived step token (5 min) with mfaPending=true.
func SignMFAToken(priv *rsa.PrivateKey, issuer, username string, kid ...string) (string, error) {
	now := time.Now()
	claims := Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   username,
			Issuer:    issuer,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(5 * time.Minute)),
		},
		MFAPending: true,
	}
	t := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	setKID(t, kid)
	return t.SignedString(priv)
}

// VerifyMFAToken validates an MFA step token and returns claims if mfaPending is set.
func VerifyMFAToken(pub *rsa.PublicKey, issuer, tokenStr string) (*Claims, error) {
	p := jwt.NewParser(
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithIssuer(issuer),
		jwt.WithExpirationRequired(),
	)
	claims := &Claims{}
	_, err := p.ParseWithClaims(tokenStr, claims, func(*jwt.Token) (any, error) { return pub, nil })
	if err != nil {
		return nil, err
	}
	if !claims.MFAPending {
		return nil, fmt.Errorf("not an MFA token")
	}
	return claims, nil
}

// SignLogoutToken issues a short-lived backchannel logout token (OIDC Back-Channel Logout).
// Clients verify the signature and the presence of the backchannel-logout event claim.
// reason, when non-empty, is carried as the "reason" claim.
func SignLogoutToken(priv *rsa.PrivateKey, issuer, subject, reason string, kid ...string) (string, error) {
	jtiBytes := make([]byte, 16)
	if _, err := rand.Read(jtiBytes); err != nil {
		return "", err
	}
	now := time.Now()
	claims := jwt.MapClaims{
		"iss": issuer,
		"sub": subject,
		"iat": now.Unix(),
		"exp": now.Add(5 * time.Minute).Unix(),
		"jti": fmt.Sprintf("%x", jtiBytes),
		"events": map[string]any{
			"http://schemas.openid.net/event/backchannel-logout": map[string]any{},
		},
	}
	if reason != "" {
		claims["reason"] = reason
	}
	t := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	setKID(t, kid)
	return t.SignedString(priv)
}

func parseToken(pub *rsa.PublicKey, issuer, audience, tokenStr string) (*Claims, error) {
	p := jwt.NewParser(
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithIssuer(issuer),
		jwt.WithAudience(audience),
		jwt.WithExpirationRequired(),
	)
	claims := &Claims{}
	_, err := p.ParseWithClaims(tokenStr, claims, func(*jwt.Token) (any, error) { return pub, nil })
	if err != nil {
		return nil, err
	}
	return claims, nil
}

// tokenKID reads the kid header from an unverified JWT. ok is false when the
// token is malformed or has no kid.
func tokenKID(tokenStr string) (kid string, ok bool) {
	parts := strings.Split(tokenStr, ".")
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
	if err := json.Unmarshal(raw, &h); err != nil || h.KID == "" {
		return "", false
	}
	return h.KID, true
}

func verifyAny(keys []VerificationKey, issuer, audience, tokenStr string, mfaOnly bool) (*Claims, error) {
	if len(keys) == 0 {
		return nil, fmt.Errorf("no verification keys")
	}
	kid, hasKID := tokenKID(tokenStr)
	candidates := keys
	if hasKID {
		candidates = nil
		for _, k := range keys {
			if k.KID == kid {
				candidates = append(candidates, k)
			}
		}
		if len(candidates) == 0 {
			return nil, fmt.Errorf("unknown key id")
		}
	}
	var lastErr error
	for _, k := range candidates {
		claims := &Claims{}
		opts := []jwt.ParserOption{
			jwt.WithValidMethods([]string{"RS256"}),
			jwt.WithIssuer(issuer),
			jwt.WithExpirationRequired(),
		}
		if audience != "" {
			opts = append(opts, jwt.WithAudience(audience))
		}
		p := jwt.NewParser(opts...)
		pub := k.Public
		_, err := p.ParseWithClaims(tokenStr, claims, func(*jwt.Token) (any, error) { return pub, nil })
		if err != nil {
			lastErr = err
			continue
		}
		if mfaOnly && !claims.MFAPending {
			lastErr = fmt.Errorf("not an MFA token")
			continue
		}
		return claims, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("invalid token")
	}
	return nil, lastErr
}

// VerifyAccessAny validates a token for the account-manager audience against
// the key ring (active and retired keys).
func VerifyAccessAny(keys []VerificationKey, issuer, tokenStr string) (*Claims, error) {
	return verifyAny(keys, issuer, "account-manager", tokenStr, false)
}

// VerifyMFATokenAny validates an MFA step token against the key ring.
func VerifyMFATokenAny(keys []VerificationKey, issuer, tokenStr string) (*Claims, error) {
	return verifyAny(keys, issuer, "", tokenStr, true)
}
