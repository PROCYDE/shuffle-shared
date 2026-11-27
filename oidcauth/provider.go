// Package oidcauth contains the security relevant parts of Shuffle's OpenID
// Connect login: resolving and verifying the identity provider, verifying ID
// tokens, binding a Shuffle account to one provider identity, and binding a
// login to the browser that started it.
package oidcauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

const discoveryPath = "/.well-known/openid-configuration"

// Endpoints is what an organisation has configured for its identity
// provider. AuthorizationURL may also be the issuer URL or the discovery
// document URL; TokenURL is then optional.
type Endpoints struct {
	AuthorizationURL string
	TokenURL         string
}

// Provider is a resolved and verified identity provider.
type Provider struct {
	Issuer           string
	AuthorizationURL string
	TokenURL         string
	verifier         *oidc.IDTokenVerifier
	clientID         string
}

// Resolver resolves identity providers and caches them, including their
// signing keys.
type Resolver struct {
	// Client is used for discovery and key retrieval; nil uses a client with
	// a 10 second timeout.
	Client *http.Client
	// TTL is how long a resolved provider is cached.
	TTL time.Duration

	mu    sync.Mutex
	cache map[string]cachedProvider
}

type cachedProvider struct {
	p       *Provider
	expires time.Time
}

// ErrNoProvider means no discovery document matched the configuration.
var ErrNoProvider = errors.New("oidcauth: no OpenID provider found for the configured URLs")

// Resolve finds the provider for the configured endpoints. A candidate
// issuer is only accepted if its discovery document matches the
// configuration:
//
//   - the configured URL is the discovery document or the issuer itself, or
//   - the discovery document lists exactly the configured authorization URL
//     (and token URL, if configured) as its endpoints.
//
// Candidates are the configured URL itself and every path prefix of it,
// which covers Keycloak, Okta, Auth0, Google, ADFS and others, plus the
// tenant "/v2.0" issuer of Microsoft Entra ID. Nothing is guessed: an issuer
// that cannot be verified this way is rejected.
func (r *Resolver) Resolve(ctx context.Context, clientID string, ep Endpoints) (*Provider, error) {
	ep.AuthorizationURL = strings.TrimSpace(ep.AuthorizationURL)
	ep.TokenURL = strings.TrimSpace(ep.TokenURL)
	if ep.AuthorizationURL == "" {
		return nil, errors.New("oidcauth: authorization URL is empty")
	}
	if clientID == "" {
		return nil, errors.New("oidcauth: client ID is empty")
	}
	key := clientID + "\x00" + ep.AuthorizationURL + "\x00" + ep.TokenURL

	r.mu.Lock()
	if c, ok := r.cache[key]; ok && time.Now().Before(c.expires) {
		r.mu.Unlock()
		return c.p, nil
	}
	r.mu.Unlock()

	p, err := r.resolve(ctx, clientID, ep)
	if err != nil {
		return nil, err
	}

	ttl := r.TTL
	if ttl <= 0 {
		ttl = time.Hour
	}
	r.mu.Lock()
	if r.cache == nil {
		r.cache = map[string]cachedProvider{}
	}
	r.cache[key] = cachedProvider{p: p, expires: time.Now().Add(ttl)}
	r.mu.Unlock()
	return p, nil
}

type discoveryDoc struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

func (r *Resolver) client() *http.Client {
	if r.Client != nil {
		return r.Client
	}
	return &http.Client{Timeout: 10 * time.Second}
}

func (r *Resolver) resolve(ctx context.Context, clientID string, ep Endpoints) (*Provider, error) {
	configured, err := url.Parse(ep.AuthorizationURL)
	if err != nil || configured.Scheme == "" || configured.Host == "" {
		return nil, fmt.Errorf("oidcauth: invalid authorization URL %q", ep.AuthorizationURL)
	}

	var tried []string
	for _, c := range candidates(configured) {
		doc, err := r.fetchDiscovery(ctx, c.discoveryURL)
		tried = append(tried, c.discoveryURL)
		if err != nil {
			continue
		}
		if !c.accept(doc, ep) {
			continue
		}
		return r.newProvider(ctx, clientID, doc)
	}
	return nil, fmt.Errorf("%w (tried %s)", ErrNoProvider, strings.Join(tried, ", "))
}

type candidate struct {
	discoveryURL string
	accept       func(discoveryDoc, Endpoints) bool
}

func sameURL(a, b string) bool {
	return strings.TrimRight(a, "/") == strings.TrimRight(b, "/")
}

// endpointsMatch accepts a discovery document that names the configured
// endpoints.
func endpointsMatch(doc discoveryDoc, ep Endpoints) bool {
	if !sameURL(doc.AuthorizationEndpoint, ep.AuthorizationURL) {
		return false
	}
	return ep.TokenURL == "" || ep.TokenURL == "none" || sameURL(doc.TokenEndpoint, ep.TokenURL)
}

func candidates(u *url.URL) []candidate {
	base := *u
	base.RawQuery, base.Fragment = "", ""
	path := strings.TrimRight(base.Path, "/")
	origin := base.Scheme + "://" + base.Host

	var out []candidate
	// The discovery document itself.
	if strings.HasSuffix(path, discoveryPath) {
		out = append(out, candidate{origin + path, func(d discoveryDoc, _ Endpoints) bool {
			return d.Issuer != "" && d.AuthorizationEndpoint != ""
		}})
		return out
	}
	// The issuer itself.
	out = append(out, candidate{origin + path + discoveryPath, func(d discoveryDoc, ep Endpoints) bool {
		return sameURL(d.Issuer, origin+path) || endpointsMatch(d, ep)
	}})
	// Microsoft Entra ID: /{tenant}/oauth2/v2.0/authorize -> /{tenant}/v2.0
	if i := strings.Index(path, "/oauth2/v2.0/"); i > 0 {
		out = append(out, candidate{origin + path[:i] + "/v2.0" + discoveryPath, endpointsMatch})
	}
	// Every shorter path prefix.
	for p := path; p != ""; {
		i := strings.LastIndex(p, "/")
		if i < 0 {
			break
		}
		p = p[:i]
		out = append(out, candidate{origin + p + discoveryPath, endpointsMatch})
	}
	return out
}

func (r *Resolver) fetchDiscovery(ctx context.Context, u string) (discoveryDoc, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return discoveryDoc{}, err
	}
	resp, err := r.client().Do(req)
	if err != nil {
		return discoveryDoc{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return discoveryDoc{}, fmt.Errorf("%s: status %d", u, resp.StatusCode)
	}
	var doc discoveryDoc
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil {
		return discoveryDoc{}, err
	}
	if doc.Issuer == "" || doc.JWKSURI == "" {
		return discoveryDoc{}, fmt.Errorf("%s: incomplete discovery document", u)
	}
	return doc, nil
}

func (r *Resolver) newProvider(ctx context.Context, clientID string, doc discoveryDoc) (*Provider, error) {
	// go-oidc fetches the discovery document again and checks that the
	// issuer in it is exactly the URL it was fetched from. Its verifier
	// accepts the signing algorithms the provider announces
	// (id_token_signing_alg_values_supported, e.g. RS256, PS256, ES256) and
	// never "none" or HMAC; keys are fetched and cached by the key set.
	ctx = oidc.ClientContext(ctx, r.client())
	op, err := oidc.NewProvider(ctx, doc.Issuer)
	if err != nil {
		return nil, fmt.Errorf("oidcauth: provider %s: %w", doc.Issuer, err)
	}
	return &Provider{
		Issuer:           doc.Issuer,
		AuthorizationURL: op.Endpoint().AuthURL,
		TokenURL:         op.Endpoint().TokenURL,
		clientID:         clientID,
		verifier:         op.Verifier(&oidc.Config{ClientID: clientID}),
	}, nil
}

// Claims are the verified claims of an ID token that Shuffle uses.
type Claims struct {
	Issuer  string
	Subject string
	Email   string
	// EmailVerified is nil if the provider does not send the claim.
	EmailVerified *bool
	Nonce         string
	Roles         []string
}

// VerifyIDToken checks signature, issuer, audience, expiry and nonce of an ID
// token and returns its claims.
func (p *Provider) VerifyIDToken(ctx context.Context, rawIDToken, nonce string) (*Claims, error) {
	if rawIDToken == "" {
		return nil, errors.New("oidcauth: empty ID token")
	}
	tok, err := p.verifier.Verify(ctx, rawIDToken)
	if err != nil {
		return nil, fmt.Errorf("oidcauth: invalid ID token: %w", err)
	}
	var raw struct {
		Email         string   `json:"email"`
		EmailVerified any      `json:"email_verified"`
		Nonce         string   `json:"nonce"`
		Roles         []string `json:"roles"`
		Groups        []string `json:"groups"`
		RealmAccess   struct {
			Roles []string `json:"roles"`
		} `json:"realm_access"`
	}
	if err := tok.Claims(&raw); err != nil {
		return nil, fmt.Errorf("oidcauth: ID token claims: %w", err)
	}
	if nonce == "" || raw.Nonce != nonce {
		return nil, errors.New("oidcauth: nonce mismatch")
	}
	c := &Claims{Issuer: tok.Issuer, Subject: tok.Subject, Email: raw.Email, Nonce: raw.Nonce}
	switch v := raw.EmailVerified.(type) {
	case bool:
		c.EmailVerified = &v
	case string: // some providers send "true"/"false"
		b := strings.EqualFold(v, "true")
		c.EmailVerified = &b
	}
	seen := map[string]bool{}
	for _, list := range [][]string{raw.Roles, raw.Groups, raw.RealmAccess.Roles} {
		for _, r := range list {
			if !seen[r] {
				seen[r] = true
				c.Roles = append(c.Roles, r)
			}
		}
	}
	if c.Subject == "" {
		return nil, errors.New("oidcauth: ID token without subject")
	}
	return c, nil
}
