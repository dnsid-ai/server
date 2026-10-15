package client_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dnsid-ai/server/client"
	"github.com/dnsid-ai/server/server"
)

// TestHealthAndVersion fetches the two open routes through the generated
// client against the real handler, which proves the document, the server
// registration and the client agree on paths and shapes.
func TestHealthAndVersion(t *testing.T) {
	srv := httptest.NewServer(server.New(server.Deps{}))
	defer srv.Close()
	c, err := client.NewClientWithResponses(srv.URL, client.WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatal(err)
	}

	health, err := c.GetHealthWithResponse(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if health.StatusCode() != http.StatusOK || health.JSON200 == nil {
		t.Fatalf("GET /health = %d %s, want 200 with a JSON body", health.StatusCode(), health.Body)
	}
	if health.JSON200.Status != "ok" {
		t.Fatalf("health status = %q, want ok", health.JSON200.Status)
	}

	version, err := c.GetVersionWithResponse(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if version.StatusCode() != http.StatusOK || version.JSON200 == nil {
		t.Fatalf("GET /version = %d %s, want 200 with a JSON body", version.StatusCode(), version.Body)
	}
	if version.JSON200.Version == "" {
		t.Fatal("version is empty")
	}
}

// TestErrorShape checks that an error the server writes decodes into the
// client's typed error response: here the 501 of an operation no slice has
// implemented, reached as an admin so the auth middleware lets it through.
func TestErrorShape(t *testing.T) {
	srv := httptest.NewServer(server.New(server.Deps{Authenticator: server.Anonymous{}}))
	defer srv.Close()
	c, err := client.NewClientWithResponses(srv.URL, client.WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatal(err)
	}

	resp, err := c.PrepareKeyRotationWithResponse(t.Context(), "a.example", &client.PrepareKeyRotationParams{IdempotencyKey: "k"}, client.KeyRotationPreparationRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode() != http.StatusNotImplemented || resp.JSON501 == nil {
		t.Fatalf("POST .../tlog/key-rotation/prepare = %d %s, want 501 with a JSON body", resp.StatusCode(), resp.Body)
	}
	if resp.JSON501.Error != "not_implemented" || resp.JSON501.Message == "" {
		t.Fatalf("error = %+v, want code not_implemented and a message", resp.JSON501)
	}
}
