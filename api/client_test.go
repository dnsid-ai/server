package api_test

import (
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/api"
	"github.com/dnsid-ai/server/server"
)

// TestHealthAndVersion fetches the two system routes through the generated
// client, which proves the client and the generated routes agree on the
// paths and the response shapes.
func TestHealthAndVersion(t *testing.T) {
	srv := httptest.NewServer(server.New(server.Deps{}))
	t.Cleanup(srv.Close)

	c, err := api.NewClientWithResponses(srv.URL)
	require.NoError(t, err)
	ctx := t.Context()

	health, err := c.GetHealthWithResponse(ctx)
	require.NoError(t, err)
	require.NotNilf(t, health.JSON200, "GET /health: status %d, body %q", health.StatusCode(), health.Body)
	assert.Equal(t, api.HealthResponseStatusOk, health.JSON200.Status)

	version, err := c.GetVersionWithResponse(ctx)
	require.NoError(t, err)
	require.NotNilf(t, version.JSON200, "GET /version: status %d, body %q", version.StatusCode(), version.Body)
	assert.NotEmpty(t, version.JSON200.Version)
}
