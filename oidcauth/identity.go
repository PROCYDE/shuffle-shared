package oidcauth

import "errors"

// Identity binding.
//
// Shuffle finds the account for a login by the email address in the ID
// token. Email addresses are not identities: depending on the provider a
// user may change theirs, or log in with an address nobody verified. A
// login that only matched by email could take over somebody else's account.
//
// So an account is bound to the provider subject ("sub") on its first
// OpenID login, and every later login must present the same subject. The
// first binding requires that the provider does not report the address as
// unverified; RequireVerifiedEmail also rejects providers that do not send
// the email_verified claim at all.

// Policy controls how strictly first logins are checked.
type Policy struct {
	// RequireVerifiedEmail rejects first logins without an explicit
	// email_verified=true claim. Without it, only an explicit false is
	// rejected (Microsoft Entra ID, for example, sends no such claim).
	RequireVerifiedEmail bool
}

// Errors returned by Bind.
var (
	ErrSubjectMismatch = errors.New("oidcauth: the account is linked to a different identity at the provider")
	ErrEmailUnverified = errors.New("oidcauth: the provider has not verified this email address")
)

// Bind decides whether claims may log into an account whose linked subject
// for this organisation is linkedSubject ("" if never linked). It returns
// link=true if the subject has to be stored on the account.
func (p Policy) Bind(linkedSubject string, c *Claims) (link bool, err error) {
	if c == nil || c.Subject == "" {
		return false, errors.New("oidcauth: no subject")
	}
	if linkedSubject != "" {
		if linkedSubject != c.Subject {
			return false, ErrSubjectMismatch
		}
		return false, nil
	}
	if c.EmailVerified != nil && !*c.EmailVerified {
		return false, ErrEmailUnverified
	}
	if c.EmailVerified == nil && p.RequireVerifiedEmail {
		return false, ErrEmailUnverified
	}
	return true, nil
}
