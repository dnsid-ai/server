package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestBodyLimit sends bodies to a contract route without the contract
// check, since the document does not declare 413. TestServeWithAnonymousFile
// sends one chunked over the wire.
func TestBodyLimit(t *testing.T) {
	h := New(Deps{Authenticator: anonymous, MaxRequestBytes: 64})
	post := func(body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/agent/a.example.test/signature", strings.NewReader(body)))
		return rec
	}

	over := post(`{"signature":"` + strings.Repeat("a", 64) + `"}`)
	assert.Equal(t, http.StatusRequestEntityTooLarge, over.Code)
	got := errorBody(t, over.Body.Bytes())
	assert.Equal(t, "request_too_large", got.Error)
	assert.Equal(t, "the request body is larger than 64 bytes", got.Message)

	assert.Equal(t, http.StatusNotImplemented, post(`{"signature":"x"}`).Code, "a body under the limit reaches the stub")
}
