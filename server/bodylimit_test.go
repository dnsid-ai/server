package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestBodyLimit sends bodies to a contract route, with and without a
// Content-Length. The response is read without the contract check, since
// the document does not declare 413.
func TestBodyLimit(t *testing.T) {
	h := New(Deps{Authenticator: anonymous, MaxRequestBytes: 64})
	post := func(body string, declared bool) *http.Response {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/a.example.test/signature", strings.NewReader(body))
		if !declared {
			req.ContentLength = -1
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Result()
	}
	over := `{"signature":"` + strings.Repeat("a", 64) + `"}`
	under := `{"signature":"x"}`

	for _, declared := range []bool{true, false} {
		resp := post(over, declared)
		defer resp.Body.Close()
		require.Equal(t, http.StatusRequestEntityTooLarge, resp.StatusCode, "declared length: %v", declared)
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		assert.Equal(t, "request_too_large", errorBody(t, body).Error)
		assert.Equal(t, "the request body is larger than 64 bytes", errorBody(t, body).Message)

		ok := post(under, declared)
		defer ok.Body.Close()
		assert.Equal(t, http.StatusNotImplemented, ok.StatusCode, "a body under the limit reaches the stub; declared length: %v", declared)
	}
}
