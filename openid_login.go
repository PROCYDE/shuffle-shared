package shuffle

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"

	"github.com/shuffle/shuffle-shared/oidcauth"
)

// OpenID Connect glue between Shuffle and package oidcauth: provider
// resolution, the login start endpoint that binds a login to the browser,
// and binding accounts to the provider identity.

// openIDStartPath starts a login in the browser: it sets the state cookie
// and redirects to the provider. It lives below oidcauth.CookiePath so the
// cookie is sent to the callback.
const openIDStartPath = "/api/v1/login_openid/start"

// openIDResolvers holds one resolver per authorization URL: each uses an
// HTTP client with Shuffle's proxy and TLS settings for that URL, and
// providers of different orgs may need different ones.
var (
	openIDResolversMu sync.Mutex
	openIDResolvers   = map[string]*oidcauth.Resolver{}
)

func openIDResolverFor(authorizationURL string) *oidcauth.Resolver {
	openIDResolversMu.Lock()
	defer openIDResolversMu.Unlock()
	r, ok := openIDResolvers[authorizationURL]
	if !ok {
		r = &oidcauth.Resolver{Client: GetExternalClient(authorizationURL)}
		openIDResolvers[authorizationURL] = r
	}
	return r
}

// resolveOpenIDProvider is a variable so tests can replace it.
var resolveOpenIDProvider = func(ctx context.Context, org Org) (*oidcauth.Provider, error) {
	cfg := org.SSOConfig
	r := openIDResolverFor(cfg.OpenIdAuthorization)
	p, err := r.Resolve(ctx, cfg.OpenIdClientId, oidcauth.Endpoints{
		AuthorizationURL: cfg.OpenIdAuthorization,
		TokenURL:         cfg.OpenIdToken,
	})
	if err != nil {
		return nil, fmt.Errorf("OpenID provider of org %s: %w", org.Id, err)
	}
	return p, nil
}

func openIDCookieSecure(request *http.Request) bool {
	return request.TLS != nil || os.Getenv("SHUFFLE_COOKIE_SECURE") == "true" || project.Environment == "cloud" ||
		strings.EqualFold(request.Header.Get("X-Forwarded-Proto"), "https")
}

// isSSORedirectURL reports whether u can be sent to the browser as SSO
// redirect: the start path of GetOpenIdUrl or an absolute http(s) URL.
func isSSORedirectURL(u string) bool {
	return strings.HasPrefix(u, openIDStartPath+"?") || strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "http://")
}

// openIDStartURL is the URL the browser opens to log in. Without an
// expected user nothing is stored until the browser actually starts.
func openIDStartURL(orgID, state string) string {
	q := url.Values{}
	if state != "" {
		q.Set("state", state)
	} else {
		q.Set("org", orgID)
	}
	return openIDStartPath + "?" + q.Encode()
}

// HandleOpenIdStart starts an OpenID login: GET ?org=<id> for a plain login,
// GET ?state=<state> for a login prepared by GetOpenIdUrl. It binds the
// login to this browser and redirects to the provider.
func HandleOpenIdStart(resp http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet {
		resp.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	ctx := GetContext(request)
	query := request.URL.Query()

	var authURL, state string
	if s := query.Get("state"); s != "" {
		transaction, err := peekOpenIDLoginTransaction(s)
		if err != nil || transaction.AuthorizationURL == "" || transaction.Started {
			if err == nil && transaction.Started {
				err = errors.New("already started")
			}
			log.Printf("[WARNING] OpenID start with unknown or used state: %v", err)
			resp.WriteHeader(http.StatusBadRequest)
			resp.Write([]byte(`{"success": false, "reason": "Login expired, please try again"}`))
			return
		}
		// A login prepared for a logged in user (e.g. linking the account)
		// may only be started by that user's browser. Otherwise the prepared
		// state could be planted in another browser, which would then be
		// logged in as the preparing user (login CSRF).
		if transaction.ExpectedUser != "" {
			user, err := HandleApiAuthentication(resp, request)
			if err != nil || user.Id != transaction.ExpectedUser {
				log.Printf("[AUDIT] OpenID start for a login prepared for user %s rejected: not that user's session", transaction.ExpectedUser)
				resp.WriteHeader(http.StatusForbidden)
				resp.Write([]byte(`{"success": false, "reason": "Please log in again to continue"}`))
				return
			}
		}
		transaction.Started = true
		if err := storeOpenIDLoginTransaction(s, transaction); err != nil {
			log.Printf("[ERROR] Marking OpenID login as started: %s", err)
			resp.WriteHeader(http.StatusInternalServerError)
			return
		}
		authURL, state = transaction.AuthorizationURL, s
	} else {
		org, err := GetOrg(ctx, query.Get("org"))
		if err != nil || org == nil || org.SSOConfig.OpenIdClientId == "" {
			resp.WriteHeader(http.StatusBadRequest)
			resp.Write([]byte(`{"success": false, "reason": "OpenID is not configured for this organization"}`))
			return
		}
		authURL, state, err = newOpenIDLogin(request, *org, User{}, "")
		if err != nil {
			log.Printf("[ERROR] Starting OpenID login for org %s: %s", org.Id, err)
			if errors.Is(err, errStoreOpenIDState) {
				resp.WriteHeader(http.StatusServiceUnavailable)
				resp.Write([]byte(`{"success": false, "reason": "Could not store the login, please try again"}`))
				return
			}
			resp.WriteHeader(http.StatusBadGateway)
			resp.Write([]byte(`{"success": false, "reason": "Could not reach the identity provider"}`))
			return
		}
	}

	oidcauth.SetStateCookie(resp, state, openIDCookieSecure(request))
	http.Redirect(resp, request, authURL, http.StatusFound)
}

func openIDIdentityPolicy() oidcauth.Policy {
	return oidcauth.Policy{RequireVerifiedEmail: strings.EqualFold(os.Getenv("SHUFFLE_OPENID_REQUIRE_VERIFIED_EMAIL"), "true")}
}

// bindOpenIDIdentity makes sure user is always logged in by the same
// provider identity, see package oidcauth. It links the identity on the
// first login; the caller persists the user.
func bindOpenIDIdentity(user *User, orgID string, claims OpenidUserinfo) error {
	user.InitSSOInfos()
	info, _ := user.GetSSOInfo(orgID)
	link, err := openIDIdentityPolicy().Bind(info.Sub, &oidcauth.Claims{Subject: claims.Sub, Email: claims.Email, EmailVerified: claims.EmailVerified})
	if err != nil {
		if errors.Is(err, oidcauth.ErrSubjectMismatch) {
			log.Printf("[AUDIT] OpenID login for %s rejected: account %s is linked to another identity", claims.Email, user.Id)
		} else {
			log.Printf("[AUDIT] OpenID login for %s rejected: %s", claims.Email, err)
		}
		return err
	}
	if link {
		info.Sub = claims.Sub
		user.SetSSOInfo(orgID, info)
		log.Printf("[AUDIT] Linked account %s to its OpenID subject in org %s", claims.Email, orgID)
	}
	return nil
}
