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
// document, which declares neither 413 nor 429.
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

func TestLimitsRateLimitEachClient(t *testing.T) {
	h := New(Deps{Limits: Limits{Rate: 1, Burst: 2}})
	get := func(remote string) *http.Response {
		req := httptest.NewRequest(http.MethodGet, "/health", nil)
		req.RemoteAddr = remote
		return serveRaw(h, req)
	}

	for range 2 {
		resp := get("192.0.2.1:1000")
		resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
	}
	resp := get("192.0.2.1:2000")
	defer resp.Body.Close()
	require.Equal(t, http.StatusTooManyRequests, resp.StatusCode, "the port is not part of the client")
	assert.Equal(t, "1", resp.Header.Get("Retry-After"))
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, "rate_limited", errorBody(t, body).Error)

	other := get("192.0.2.2:1000")
	defer other.Body.Close()
	assert.Equal(t, http.StatusOK, other.StatusCode, "another client has its own bucket")
}

func TestLimitsTakeTheClientFromTheHeaderLastValue(t *testing.T) {
	h := New(Deps{Limits: Limits{Rate: 1, Burst: 1, ClientIPHeader: "X-Forwarded-For"}})
	get := func(forwarded string) int {
		req := httptest.NewRequest(http.MethodGet, "/health", nil)
		req.RemoteAddr = "10.0.0.1:1000"
		req.Header.Set("X-Forwarded-For", forwarded)
		resp := serveRaw(h, req)
		resp.Body.Close()
		return resp.StatusCode
	}

	assert.Equal(t, http.StatusOK, get("198.51.100.7, 192.0.2.1"))
	assert.Equal(t, http.StatusTooManyRequests, get("203.0.113.9, 192.0.2.1"), "a value the client wrote earlier in the header does not change who it is")
	assert.Equal(t, http.StatusOK, get("192.0.2.2"))
}

func TestLimitsZeroValueSetsNoRateLimit(t *testing.T) {
	h := New(Deps{})
	for range 50 {
		resp := serveRaw(h, httptest.NewRequest(http.MethodGet, "/health", nil))
		resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
	}
}
