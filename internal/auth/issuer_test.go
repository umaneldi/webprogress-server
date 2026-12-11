package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ydethe/webprogress/internal/config"
)

// An Authentik-style provider advertises an issuer with a trailing slash; New
// must use it verbatim rather than deriving it by trimming the metadata URL.
func TestNewUsesIssuerFromMetadata(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/application/o/app/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 srv.URL + "/application/o/app/",
			"authorization_endpoint": srv.URL + "/authorize",
			"token_endpoint":         srv.URL + "/token",
			"jwks_uri":               srv.URL + "/jwks",
		})
	}))
	defer srv.Close()

	cfg := &config.Settings{
		OIDCClientID:          "client",
		OIDCServerMetadataURL: srv.URL + "/application/o/app/.well-known/openid-configuration",
		SessionSecret:         "test",
	}
	if _, err := New(context.Background(), cfg, nil); err != nil {
		t.Fatalf("New: %v", err)
	}
}
