// Integration tests for oidcauth against a real Keycloak.
//
//	cd oidcauth/integration && go test ./...
package integration

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/shuffle/shuffle-shared/oidcauth"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
	"golang.org/x/oauth2"
)

const (
	realm        = "example"
	clientID     = "shuffle"
	clientSecret = "shuffle-test-secret"
	redirectURI  = "http://127.0.0.1:1/api/v1/login_openid"
)

var keycloakURL string

const realmJSON = `{
  "realm": "example", "enabled": true, "defaultSignatureAlgorithm": "PS256",
  "clients": [{
    "clientId": "shuffle", "secret": "shuffle-test-secret", "enabled": true,
    "publicClient": false, "standardFlowEnabled": true, "directAccessGrantsEnabled": false,
    "redirectUris": ["http://127.0.0.1:1/*"],
    "attributes": {"pkce.code.challenge.method": "S256"},
    "protocolMappers": [{
      "name": "realm roles", "protocol": "openid-connect", "protocolMapper": "oidc-usermodel-realm-role-mapper",
      "config": {"claim.name": "roles", "multivalued": "true", "id.token.claim": "true", "access.token.claim": "true", "jsonType.label": "String"}
    }]
  }],
  "roles": {"realm": [{"name": "shuffle-admin"}]},
  "users": [
    {"username": "alice", "enabled": true, "email": "alice@example.org", "emailVerified": true, "firstName": "Alice", "lastName": "A",
     "credentials": [{"type": "password", "value": "alice-pw", "temporary": false}], "realmRoles": ["shuffle-admin"]},
    {"username": "mallory", "enabled": true, "email": "alice@example.org.invalid", "emailVerified": false, "firstName": "Mallory", "lastName": "M",
     "credentials": [{"type": "password", "value": "mallory-pw", "temporary": false}]}
  ]
}`

func TestMain(m *testing.M) {
	ctx := context.Background()
	image := os.Getenv("OIDCAUTH_KEYCLOAK_IMAGE")
	if image == "" {
		image = "quay.io/keycloak/keycloak:26.4.2"
	}
	ctr, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        image,
			Cmd:          []string{"start-dev", "--import-realm", "--http-port=8080"},
			Env:          map[string]string{"KC_BOOTSTRAP_ADMIN_USERNAME": "admin", "KC_BOOTSTRAP_ADMIN_PASSWORD": "admin"},
			ExposedPorts: []string{"8080/tcp"},
			Files: []testcontainers.ContainerFile{{
				Reader: strings.NewReader(realmJSON), ContainerFilePath: "/opt/keycloak/data/import/example.json", FileMode: 0o644,
			}},
			WaitingFor: wait.ForHTTP("/realms/example/.well-known/openid-configuration").WithPort("8080/tcp").WithStartupTimeout(3 * time.Minute),
		},
		Started: true,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "start keycloak:", err)
		os.Exit(1)
	}
	host, _ := ctr.Host(ctx)
	port, _ := ctr.MappedPort(ctx, "8080/tcp")
	keycloakURL = fmt.Sprintf("http://%s:%s", host, port.Port())
	code := m.Run()
	_ = ctr.Terminate(ctx)
	os.Exit(code)
}

func endpoints() oidcauth.Endpoints {
	base := keycloakURL + "/realms/" + realm + "/protocol/openid-connect"
	return oidcauth.Endpoints{AuthorizationURL: base + "/auth", TokenURL: base + "/token"}
}

func random(t *testing.T) string {
	b := make([]byte, 32) // 43 characters, the PKCE minimum
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// login runs the authorization code flow with PKCE like a browser would and
// returns the raw ID token.
func login(t *testing.T, p *oidcauth.Provider, user, password, nonce string) string {
	t.Helper()
	verifier := random(t)
	sum := sha256.Sum256([]byte(verifier))
	state := random(t)

	q := url.Values{
		"client_id": {clientID}, "response_type": {"code"}, "scope": {"openid email"},
		"redirect_uri": {redirectURI}, "state": {state}, "nonce": {nonce},
		"code_challenge_method": {"S256"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])},
	}
	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	resp, err := browser.Get(p.AuthorizationURL + "?" + q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	m := regexp.MustCompile(`action="([^"]+)"`).FindSubmatch(page)
	if m == nil {
		t.Fatalf("no login form: %s", page[:min(len(page), 500)])
	}
	action := strings.ReplaceAll(string(m[1]), "&amp;", "&")
	resp, err = browser.PostForm(action, url.Values{"username": {user}, "password": {password}, "credentialId": {""}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || loc.Query().Get("code") == "" {
		t.Fatalf("no code in redirect (%d): %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if loc.Query().Get("state") != state {
		t.Fatal("state not echoed")
	}

	conf := &oauth2.Config{ClientID: clientID, ClientSecret: clientSecret, RedirectURL: redirectURI,
		Endpoint: oauth2.Endpoint{TokenURL: p.TokenURL, AuthStyle: oauth2.AuthStyleInParams}}
	tok, err := conf.Exchange(context.Background(), loc.Query().Get("code"), oauth2.VerifierOption(verifier))
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	raw, _ := tok.Extra("id_token").(string)
	return raw
}

func TestCodeFlowWithKeycloak(t *testing.T) {
	ctx := context.Background()
	p, err := (&oidcauth.Resolver{}).Resolve(ctx, clientID, endpoints())
	if err != nil {
		t.Fatal(err)
	}
	if p.Issuer != keycloakURL+"/realms/"+realm {
		t.Fatalf("issuer = %s", p.Issuer)
	}

	nonce := random(t)
	raw := login(t, p, "alice", "alice-pw", nonce)
	c, err := p.VerifyIDToken(ctx, raw, nonce)
	if err != nil {
		t.Fatal(err)
	}
	if c.Email != "alice@example.org" || c.EmailVerified == nil || !*c.EmailVerified {
		t.Fatalf("claims: %+v", c)
	}
	if len(c.Roles) == 0 || c.Roles[0] != "shuffle-admin" {
		t.Errorf("roles = %v", c.Roles)
	}

	// The same token with another expected nonce (replay into another login).
	if _, err := p.VerifyIDToken(ctx, raw, random(t)); err == nil {
		t.Fatal("token accepted for another login")
	}
	// A tampered payload.
	parts := strings.Split(raw, ".")
	parts[1] = base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin","email":"admin@example.org"}`))
	if _, err := p.VerifyIDToken(ctx, strings.Join(parts, "."), nonce); err == nil {
		t.Fatal("tampered token accepted")
	}
	// A provider resolved for another client must not accept it.
	other, err := (&oidcauth.Resolver{}).Resolve(ctx, "another-client", endpoints())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.VerifyIDToken(ctx, raw, nonce); err == nil {
		t.Fatal("token accepted for another audience")
	}
}

func TestUnverifiedEmailCannotClaimAnAccount(t *testing.T) {
	ctx := context.Background()
	p, err := (&oidcauth.Resolver{}).Resolve(ctx, clientID, endpoints())
	if err != nil {
		t.Fatal(err)
	}
	nonce := random(t)
	c, err := p.VerifyIDToken(ctx, login(t, p, "mallory", "mallory-pw", nonce), nonce)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (oidcauth.Policy{}).Bind("", c); !errors.Is(err, oidcauth.ErrEmailUnverified) {
		t.Fatalf("unverified first login: %v", err)
	}
	// Even with the right email, an account linked to alice stays alice's.
	if _, err := (oidcauth.Policy{}).Bind("alice-subject", c); !errors.Is(err, oidcauth.ErrSubjectMismatch) {
		t.Fatalf("other subject: %v", err)
	}
}

func TestIssuerEnteredInsteadOfAuthorizationURL(t *testing.T) {
	p, err := (&oidcauth.Resolver{}).Resolve(context.Background(), clientID, oidcauth.Endpoints{AuthorizationURL: keycloakURL + "/realms/" + realm})
	if err != nil {
		t.Fatal(err)
	}
	if p.AuthorizationURL != endpoints().AuthorizationURL || p.TokenURL != endpoints().TokenURL {
		t.Fatalf("endpoints from discovery: %s %s", p.AuthorizationURL, p.TokenURL)
	}
}
