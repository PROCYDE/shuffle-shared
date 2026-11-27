package shuffle

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestGetRequestIpTrustedProxies(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	// spoofed by the client, then appended by two proxies
	req.Header.Set("X-Forwarded-For", "6.6.6.6, 203.0.113.7, 10.0.0.2")

	if got := GetRequestIp(req); got != "6.6.6.6" {
		t.Fatalf("default = %q, want first entry", got)
	}
	t.Setenv("SHUFFLE_TRUSTED_PROXY_COUNT", "2")
	if got := GetRequestIp(req); got != "203.0.113.7" {
		t.Fatalf("with two trusted proxies = %q", got)
	}
	t.Setenv("SHUFFLE_TRUSTED_PROXY_COUNT", "5")
	if got := GetRequestIp(req); got != "6.6.6.6" {
		t.Fatalf("more proxies than entries = %q", got)
	}
}

func TestValidateRequestOverloadIsConfigurable(t *testing.T) {
	request := func() *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/login", nil)
		r.Header.Set("X-Forwarded-For", "198.51.100.23")
		return r
	}
	hit := func(n int) (rejected int) {
		for i := 0; i < n; i++ {
			if ValidateRequestOverload(httptest.NewRecorder(), request()) != nil {
				rejected++
			}
		}
		return rejected
	}
	reset := func() { DeleteCache(request().Context(), "userrequest_198.51.100.23") }

	reset()
	if got := hit(7); got != 2 {
		t.Fatalf("default limit: %d of 7 rejected, want 2", got)
	}

	reset()
	t.Setenv("SHUFFLE_REQUEST_LIMIT_PER_MINUTE", "20")
	if got := hit(20); got != 0 {
		t.Fatalf("raised limit: %d rejected", got)
	}

	reset()
	t.Setenv("SHUFFLE_REQUEST_LIMIT_PER_MINUTE", "0")
	if got := hit(50); got != 0 {
		t.Fatalf("disabled limit: %d rejected", got)
	}
}
