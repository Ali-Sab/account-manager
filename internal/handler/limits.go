package handler

import (
	"net/http"

	"account-manager/internal/middleware"
)

// Limits holds the counters that handlers take before they check a credential.
// A nil *Limits, or a nil field, turns the related check off.
type Limits struct {
	// ClientAuthFailures counts failed OAuth client authentications per client address.
	ClientAuthFailures *middleware.RateLimiter
	// SecondFactorFailures counts wrong TOTP, recovery and reset codes per account.
	SecondFactorFailures *middleware.RateLimiter
	// EmailSends counts verification emails per account (adding or resending).
	EmailSends *middleware.RateLimiter
	// RotateKeyAttempts counts emergency sign-out password attempts per account.
	RotateKeyAttempts *middleware.RateLimiter
}

// EmailSendMax is the per-account budget for verification emails in one window.
const EmailSendMax = 3

// RotateKeyMax is the per-account budget for emergency sign-out attempts in one window.
const RotateKeyMax = 3

func (a *App) reserveRotateKey(username string) (release func(), ok bool) {
	if a.Limits == nil || a.Limits.RotateKeyAttempts == nil {
		return func() {}, true
	}
	return a.Limits.RotateKeyAttempts.Reserve("user:" + username)
}

// reserveEmailSend takes one send slot for username. ok=false means the
// account must wait for the window to reset.
func (a *App) reserveEmailSend(username string) (release func(), ok bool) {
	if a.Limits == nil || a.Limits.EmailSends == nil {
		return func() {}, true
	}
	return a.Limits.EmailSends.Reserve("user:" + username)
}

func (a *App) reserveClientAuth(r *http.Request) (release func(), ok bool) {
	if a.Limits == nil {
		return func() {}, true
	}
	return a.Limits.ClientAuthFailures.Reserve(middleware.ClientKey(r))
}

func (a *App) reserveSecondFactor(username string) (release func(), ok bool) {
	if a.Limits == nil {
		return func() {}, true
	}
	return a.Limits.SecondFactorFailures.Reserve("user:" + username)
}

func tooManyAttempts(w http.ResponseWriter) {
	w.Header().Set("Retry-After", middleware.RetryAfterSeconds)
	jsonErr(w, http.StatusTooManyRequests, middleware.TooManyMessage)
}
