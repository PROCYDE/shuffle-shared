package shuffle

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	opensearch "github.com/shuffle/opensearch-go/v4"
	"github.com/shuffle/opensearch-go/v4/opensearchapi"
)

func sessionTestUser(created, active time.Duration) User {
	now := time.Now()
	return User{
		Id:                    "user-1",
		Session:               "old-token",
		SessionCreatedAt:      now.Add(-created).Unix(),
		SessionLastActivityAt: now.Add(-active).Unix(),
		ValidatedSessionOrgs:  []string{"org-1"},
	}
}

func TestDropExpiredSession(t *testing.T) {
	t.Setenv("SHUFFLE_SESSION_IDLE_TIMEOUT", "3600")
	t.Setenv("SHUFFLE_SESSION_MAX_LIFETIME", "36000")

	tests := []struct {
		name            string
		created, active time.Duration
		keep            bool
	}{
		{"valid", time.Hour, time.Minute, true},
		{"idle", 2 * time.Hour, 2 * time.Hour, false},
		{"max lifetime exceeded although active", 11 * time.Hour, time.Minute, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			user := sessionTestUser(tt.created, tt.active)
			dropExpiredSession(context.Background(), &user)
			if kept := user.Session == "old-token"; kept != tt.keep {
				t.Fatalf("session kept = %v, want %v", kept, tt.keep)
			}
			if !tt.keep && (user.SessionCreatedAt != 0 || user.SessionLastActivityAt != 0 || len(user.ValidatedSessionOrgs) != 0) {
				t.Fatalf("expired session left data behind: %+v", user)
			}
		})
	}
}

func TestMaxLifetimeIsOptional(t *testing.T) {
	t.Setenv("SHUFFLE_SESSION_IDLE_TIMEOUT", "3600")
	t.Setenv("SHUFFLE_SESSION_MAX_LIFETIME", "")

	user := sessionTestUser(1000*time.Hour, time.Minute)
	if reason := sessionExpiredReason(&user, time.Now()); reason != "" {
		t.Fatalf("expired without a max lifetime: %s", reason)
	}
}

// A login with a still valid session reuses its token; the lifetime has to
// start again, otherwise the user is logged out with the next request.
func TestSetSessionRestartsLifetime(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(resp http.ResponseWriter, request *http.Request) {
		resp.Header().Set("Content-Type", "application/json")
		resp.WriteHeader(http.StatusCreated)
		resp.Write([]byte(`{"_index":"users","_id":"user-1","result":"created","_shards":{"total":1,"successful":1,"failed":0}}`))
	}))
	defer server.Close()

	client, err := opensearchapi.NewClient(opensearchapi.Config{Client: opensearch.Config{Addresses: []string{server.URL}}})
	if err != nil {
		t.Fatal(err)
	}
	oldEs, oldDbType := project.Es, project.DbType
	project.Es, project.DbType = *client, "opensearch"
	t.Cleanup(func() { project.Es, project.DbType = oldEs, oldDbType })

	t.Setenv("SHUFFLE_SESSION_IDLE_TIMEOUT", "3600")
	t.Setenv("SHUFFLE_SESSION_MAX_LIFETIME", "36000")
	user := sessionTestUser(9*time.Hour+59*time.Minute, time.Minute)
	dropExpiredSession(context.Background(), &user)
	if err := SetSession(context.Background(), &user, user.Session); err != nil {
		t.Fatal(err)
	}
	if user.Session != "old-token" {
		t.Fatalf("valid session was replaced: %q", user.Session)
	}
	if reason := sessionExpiredReason(&user, time.Now().Add(30*time.Minute)); reason != "" {
		t.Fatalf("session expired 30 minutes after the login: %s", reason)
	}
}
