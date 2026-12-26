package middleware

import (
	"context"
	"crypto/rsa"
	"net/http"
	"strings"

	"account-manager/internal/auth"
)

type contextKey string

const ClaimsKey contextKey = "claims"

// RequireAuth validates the Bearer RS256 JWT and attaches claims to the request context.
func RequireAuth(pub *rsa.PublicKey, issuer string) func(http.Handler) http.Handler {
	return RequireAuthAny([]auth.VerificationKey{{KID: auth.DefaultKID, Public: pub}}, issuer)
}

// RequireAuthAny validates the Bearer RS256 JWT against the key ring (active
// and retired keys), selecting by the token's kid header.
func RequireAuthAny(keys []auth.VerificationKey, issuer string) func(http.Handler) http.Handler {
	return RequireAuthFunc(func() []auth.VerificationKey { return keys }, issuer)
}

// RequireAuthFunc is RequireAuthAny with a key ring that is read on every
// request, so a live server sees keys rotated on disk.
func RequireAuthFunc(keys func() []auth.VerificationKey, issuer string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			header := r.Header.Get("Authorization")
			if !strings.HasPrefix(header, "Bearer ") {
				http.Error(w, `{"error":"Unauthorized"}`, http.StatusUnauthorized)
				return
			}
			claims, err := auth.VerifyAccessAny(keys(), issuer, strings.TrimPrefix(header, "Bearer "))
			if err != nil {
				http.Error(w, `{"error":"Unauthorized"}`, http.StatusUnauthorized)
				return
			}
			ctx := context.WithValue(r.Context(), ClaimsKey, claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}
