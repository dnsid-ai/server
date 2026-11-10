package anonymous

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/server"
)

func TestAnonymous(t *testing.T) {
	p, err := Anonymous{}.Authenticate(httptest.NewRequest(http.MethodGet, "/api/v1/agent", nil))
	require.NoError(t, err)
	assert.Equal(t, &server.Principal{Name: "anonymous"}, p)

	var logs bytes.Buffer
	Anonymous{}.ApplyLogger(slog.New(slog.NewTextHandler(&logs, nil)))
	assert.Contains(t, logs.String(), "level=WARN")
	assert.Contains(t, logs.String(), "every request under /api/v1 or to /metrics is accepted")
}
