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

// serveRaw runs req through h without checking the response against the
// document, which does not declare 413.
func serveRaw(h http.Handler, req *http.Request) *http.Response {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Result()
}

// readBody answers 200 after reading the whole body, or 400 when the read
// fails.
var readBody = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	if _, err := io.Copy(io.Discard, r.Body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
	}
})

func TestLimitsRefuseADeclaredBodyOverTheLimit(t *testing.T) {
	h := New(Deps{}, WithHandler("POST /upload", readBody))

	req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(strings.Repeat("a", DefaultMaxRequestBytes+1)))
	resp := serveRaw(h, req)
	defer resp.Body.Close()
	require.Equal(t, http.StatusRequestEntityTooLarge, resp.StatusCode)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, "request_too_large", errorBody(t, body).Error)

	ok := serveRaw(h, httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader("small")))
	defer ok.Body.Close()
	assert.Equal(t, http.StatusOK, ok.StatusCode)
}

func TestLimitsReadAnUndeclaredBodyUpToTheLimit(t *testing.T) {
	var got string
	echo := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = string(b)
	})
	h := New(Deps{Limits: Limits{MaxRequestBytes: 10}}, WithHandler("POST /upload", echo))
	post := func(body string) *http.Response {
		req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(body))
		req.ContentLength = -1
		return serveRaw(h, req)
	}

	resp := post(strings.Repeat("a", 11))
	defer resp.Body.Close()
	require.Equal(t, http.StatusRequestEntityTooLarge, resp.StatusCode)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, "request_too_large", errorBody(t, body).Error)

	ok := post("0123456789")
	defer ok.Body.Close()
	assert.Equal(t, http.StatusOK, ok.StatusCode)
	assert.Equal(t, "0123456789", got, "a body at the limit reaches the handler whole")
}
