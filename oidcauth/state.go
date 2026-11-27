package oidcauth

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"time"
)

// Browser binding.
//
// The state parameter alone does not prove that the browser finishing a
// login is the one that started it: an attacker can start a login, stop at
// the callback and hand the callback URL to a victim, who is then logged
// into the attacker's account (login CSRF). The browser that starts a login
// therefore gets a short-lived cookie that the callback must present.
//
// The cookie name contains a hash of the state, so several logins in
// parallel tabs do not overwrite each other.

// CookiePath limits the cookie to the OpenID endpoints.
const CookiePath = "/api/v1/login_openid"

// StateCookieTTL is how long a login may take.
const StateCookieTTL = 10 * time.Minute

// ErrStateCookie means the callback came from a browser that did not start
// the login.
var ErrStateCookie = errors.New("oidcauth: login was not started in this browser")

func stateCookieName(state string) string {
	sum := sha256.Sum256([]byte(state))
	return "shuffle_oidc_" + hex.EncodeToString(sum[:8])
}

// SetStateCookie binds state to the browser of resp.
func SetStateCookie(resp http.ResponseWriter, state string, secure bool) {
	http.SetCookie(resp, &http.Cookie{
		Name:     stateCookieName(state),
		Value:    state,
		Path:     CookiePath,
		MaxAge:   int(StateCookieTTL.Seconds()),
		HttpOnly: true,
		Secure:   secure,
		// Lax: the callback is a top-level GET redirect from the provider.
		SameSite: http.SameSiteLaxMode,
	})
}

// CheckStateCookie verifies that the request carries the cookie for state
// and clears it.
func CheckStateCookie(resp http.ResponseWriter, req *http.Request, state string, secure bool) error {
	name := stateCookieName(state)
	c, err := req.Cookie(name)
	if err != nil || subtle.ConstantTimeCompare([]byte(c.Value), []byte(state)) != 1 {
		return ErrStateCookie
	}
	http.SetCookie(resp, &http.Cookie{Name: name, Value: "", Path: CookiePath, MaxAge: -1, HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode})
	return nil
}
