package client_test

import (
	"context"
	"net/http/httptest"
	"testing"

	"github.com/dnsid-ai/server/client"
	"github.com/dnsid-ai/server/server"
)

// TestHealthAndVersion fetches the two system routes through the generated
// client, which proves the client and the generated routes agree on the
// paths and the response shapes.
func TestHealthAndVersion(t *testing.T) {
	srv := httptest.NewServer(server.New(server.Deps{}))
	defer srv.Close()

	c, err := client.NewClientWithResponses(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	health, err := c.GetHealthWithResponse(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if health.JSON200 == nil {
		t.Fatalf("GET /health: status %d, body %q", health.StatusCode(), health.Body)
	}
	if health.JSON200.Status != client.HealthResponseStatusOk {
		t.Fatalf("health status = %q, want ok", health.JSON200.Status)
	}

	version, err := c.GetVersionWithResponse(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if version.JSON200 == nil {
		t.Fatalf("GET /version: status %d, body %q", version.StatusCode(), version.Body)
	}
	if version.JSON200.Version == "" {
		t.Fatal("version is empty")
	}
}
