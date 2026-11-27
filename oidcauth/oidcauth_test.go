package oidcauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// idp is a fake identity provider: it serves a discovery document at a
// configurable issuer path and signs ID tokens.
type idp struct {
	srv        *httptest.Server
	issuerPath string
	authPath   string
	tokenPath  string
	key        any // *rsa.PrivateKey or *ecdsa.PrivateKey
	alg        jose.SignatureAlgorithm
}

func newIDP(t *testing.T, issuerPath, authPath, tokenPath string) *idp {
	return newIDPWithAlg(t, issuerPath, authPath, tokenPath, jose.RS256)
}

func newIDPWithAlg(t *testing.T, issuerPath, authPath, tokenPath string, alg jose.SignatureAlgorithm) *idp {
	t.Helper()
	var key, public any
	if alg == jose.ES256 {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		key, public = k, &k.PublicKey
	} else {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		key, public = k, &k.PublicKey
	}
	p := &idp{issuerPath: issuerPath, authPath: authPath, tokenPath: tokenPath, key: key, alg: alg}
	mux := http.NewServeMux()
	mux.HandleFunc(strings.TrimSuffix(issuerPath, "/")+discoveryPath, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                p.issuer(),
			"authorization_endpoint":                p.srv.URL + authPath,
			"token_endpoint":                        p.srv.URL + tokenPath,
			"jwks_uri":                              p.srv.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{string(p.alg)},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: public, KeyID: "k1", Algorithm: string(p.alg), Use: "sig"}}})
	})
	p.srv = httptest.NewServer(mux)
	t.Cleanup(p.srv.Close)
	return p
}

func (p *idp) issuer() string { return p.srv.URL + p.issuerPath }

func (p *idp) sign(t *testing.T, claims map[string]any) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: p.alg, Key: jose.JSONWebKey{Key: p.key, KeyID: "k1"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(claims)
	obj, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := obj.CompactSerialize()
	return out
}

func (p *idp) claims(aud, nonce string) map[string]any {
	return map[string]any{
		"iss": p.issuer(), "sub": "user-1", "aud": aud, "nonce": nonce,
		"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(),
		"email": "a@example.org", "email_verified": true,
		"realm_access": map[string]any{"roles": []string{"shuffle-admin"}},
	}
}

func TestResolveProviderLayouts(t *testing.T) {
	cases := []struct {
		name                string
		issuer, auth, token string
		configure           func(p *idp) Endpoints
	}{
		{"keycloak", "/realms/example", "/realms/example/protocol/openid-connect/auth", "/realms/example/protocol/openid-connect/token", nil},
		{"okta org server", "", "/oauth2/v1/authorize", "/oauth2/v1/token", nil},
		{"okta custom server", "/oauth2/default", "/oauth2/default/v1/authorize", "/oauth2/default/v1/token", nil},
		{"auth0 issuer with trailing slash", "/", "/authorize", "/oauth/token", nil},
		{"google", "", "/o/oauth2/v2/auth", "/token", nil},
		{"entra v2", "/tenant-1/v2.0", "/tenant-1/oauth2/v2.0/authorize", "/tenant-1/oauth2/v2.0/token", nil},
		{"adfs", "/adfs", "/adfs/oauth2/authorize", "/adfs/oauth2/token", nil},
		{"issuer entered instead of authorization URL", "/application/o/shuffle", "/application/o/authorize", "/application/o/token",
			func(p *idp) Endpoints { return Endpoints{AuthorizationURL: p.issuer()} }},
		{"discovery URL entered", "/application/o/shuffle", "/application/o/authorize", "/application/o/token",
			func(p *idp) Endpoints { return Endpoints{AuthorizationURL: p.issuer() + discoveryPath} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newIDP(t, tc.issuer, tc.auth, tc.token)
			ep := Endpoints{AuthorizationURL: p.srv.URL + tc.auth, TokenURL: p.srv.URL + tc.token}
			if tc.configure != nil {
				ep = tc.configure(p)
			}
			prov, err := (&Resolver{}).Resolve(context.Background(), "shuffle", ep)
			if err != nil {
				t.Fatal(err)
			}
			if prov.Issuer != p.issuer() {
				t.Errorf("issuer = %s, want %s", prov.Issuer, p.issuer())
			}
			if prov.AuthorizationURL != p.srv.URL+tc.auth || prov.TokenURL != p.srv.URL+tc.token {
				t.Errorf("endpoints = %s %s", prov.AuthorizationURL, prov.TokenURL)
			}
			// And the token of that provider verifies.
			if _, err := prov.VerifyIDToken(context.Background(), p.sign(t, p.claims("shuffle", "n1")), "n1"); err != nil {
				t.Errorf("verify: %v", err)
			}
		})
	}
}

func TestResolveRejectsMismatchingDiscovery(t *testing.T) {
	// A discovery document exists on the host, but for other endpoints.
	p := newIDP(t, "", "/authorize", "/token")
	_, err := (&Resolver{}).Resolve(context.Background(), "shuffle", Endpoints{
		AuthorizationURL: p.srv.URL + "/somewhere/else/authorize",
		TokenURL:         p.srv.URL + "/token",
	})
	if !errors.Is(err, ErrNoProvider) {
		t.Fatalf("expected ErrNoProvider, got %v", err)
	}
	// Right authorization URL, wrong token URL.
	_, err = (&Resolver{}).Resolve(context.Background(), "shuffle", Endpoints{
		AuthorizationURL: p.srv.URL + "/authorize",
		TokenURL:         "https://evil.example/token",
	})
	if !errors.Is(err, ErrNoProvider) {
		t.Fatalf("expected ErrNoProvider for foreign token URL, got %v", err)
	}
}

func TestVerifyIDTokenRejectsForgeries(t *testing.T) {
	p := newIDP(t, "/realms/example", "/realms/example/auth", "/realms/example/token")
	other := newIDP(t, "/realms/example", "/realms/example/auth", "/realms/example/token")
	prov, err := (&Resolver{}).Resolve(context.Background(), "shuffle", Endpoints{AuthorizationURL: p.srv.URL + "/realms/example/auth"})
	if err != nil {
		t.Fatal(err)
	}
	unsigned := func(claims map[string]any) string {
		h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
		b, _ := json.Marshal(claims)
		return h + "." + base64.RawURLEncoding.EncodeToString(b) + "."
	}
	expired := p.claims("shuffle", "n1")
	expired["exp"] = time.Now().Add(-time.Hour).Unix()
	wrongIss := p.claims("shuffle", "n1")
	wrongIss["iss"] = "https://evil.example"
	foreignKey := other.claims("shuffle", "n1")
	foreignKey["iss"] = p.issuer()

	cases := map[string]struct{ token, nonce string }{
		"unsigned (alg none)":   {unsigned(p.claims("shuffle", "n1")), "n1"},
		"signed by another key": {other.sign(t, foreignKey), "n1"},
		"other audience":        {p.sign(t, p.claims("other-client", "n1")), "n1"},
		"wrong issuer":          {p.sign(t, wrongIss), "n1"},
		"expired":               {p.sign(t, expired), "n1"},
		"wrong nonce":           {p.sign(t, p.claims("shuffle", "n1")), "n2"},
		"no nonce expected":     {p.sign(t, p.claims("shuffle", "")), ""},
		"garbage":               {"a.b.c", "n1"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := prov.VerifyIDToken(context.Background(), tc.token, tc.nonce); err == nil {
				t.Fatal("forged token accepted")
			}
		})
	}

	c, err := prov.VerifyIDToken(context.Background(), p.sign(t, p.claims("shuffle", "n1")), "n1")
	if err != nil {
		t.Fatal(err)
	}
	if c.Subject != "user-1" || c.Email != "a@example.org" || c.EmailVerified == nil || !*c.EmailVerified || len(c.Roles) != 1 {
		t.Fatalf("claims: %+v", c)
	}
}

func boolp(b bool) *bool { return &b }

func TestBind(t *testing.T) {
	cases := []struct {
		name     string
		policy   Policy
		linked   string
		claims   Claims
		wantLink bool
		wantErr  error
	}{
		{"first login, verified", Policy{}, "", Claims{Subject: "s1", EmailVerified: boolp(true)}, true, nil},
		{"first login, no claim", Policy{}, "", Claims{Subject: "s1"}, true, nil},
		{"first login, no claim, strict", Policy{RequireVerifiedEmail: true}, "", Claims{Subject: "s1"}, false, ErrEmailUnverified},
		{"first login, unverified", Policy{}, "", Claims{Subject: "s1", EmailVerified: boolp(false)}, false, ErrEmailUnverified},
		{"same subject", Policy{}, "s1", Claims{Subject: "s1", EmailVerified: boolp(false)}, false, nil},
		{"other subject with the same email", Policy{}, "s1", Claims{Subject: "attacker", EmailVerified: boolp(true)}, false, ErrSubjectMismatch},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			link, err := tc.policy.Bind(tc.linked, &tc.claims)
			if !errors.Is(err, tc.wantErr) || link != tc.wantLink {
				t.Fatalf("got link=%v err=%v", link, err)
			}
		})
	}
}

func TestStateCookie(t *testing.T) {
	rec := httptest.NewRecorder()
	SetStateCookie(rec, "state-1", true)
	cookie := rec.Result().Cookies()[0]
	if !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteLaxMode || cookie.Path != CookiePath {
		t.Fatalf("cookie attributes: %+v", cookie)
	}

	req := httptest.NewRequest(http.MethodGet, CookiePath+"?state=state-1", nil)
	req.AddCookie(cookie)
	if err := CheckStateCookie(httptest.NewRecorder(), req, "state-1", true); err != nil {
		t.Fatal(err)
	}
	// Another browser without the cookie.
	if err := CheckStateCookie(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), "state-1", true); !errors.Is(err, ErrStateCookie) {
		t.Fatalf("got %v", err)
	}
	// A cookie for another login does not fit.
	req2 := httptest.NewRequest(http.MethodGet, "/", nil)
	req2.AddCookie(&http.Cookie{Name: cookie.Name, Value: "state-2"})
	if err := CheckStateCookie(httptest.NewRecorder(), req2, "state-1", true); !errors.Is(err, ErrStateCookie) {
		t.Fatalf("got %v", err)
	}
}

// Keycloak and others sign with PS256 or ES256 instead of RS256.
func TestVerifyIDTokenSigningAlgorithms(t *testing.T) {
	for _, alg := range []jose.SignatureAlgorithm{jose.RS256, jose.PS256, jose.ES256} {
		t.Run(string(alg), func(t *testing.T) {
			p := newIDPWithAlg(t, "/realms/example", "/realms/example/auth", "/realms/example/token", alg)
			prov, err := (&Resolver{}).Resolve(context.Background(), "shuffle", Endpoints{AuthorizationURL: p.srv.URL + "/realms/example/auth"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := prov.VerifyIDToken(context.Background(), p.sign(t, p.claims("shuffle", "n1")), "n1"); err != nil {
				t.Fatalf("%s token rejected: %v", alg, err)
			}
		})
	}
}
