package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	formatlog "github.com/transparency-dev/formats/log"
	formatnote "github.com/transparency-dev/formats/note"

	"github.com/dnsid-ai/server/components/tlog/tessera"
	"github.com/dnsid-ai/server/server/generated"
)

// The log the server tests serve: its prefix, the external URL plus the
// log path, and the origin that prefix derives.
const (
	logPrefix = "https://registry.example.test/log"
	logOrigin = "registry.example.test/log"
)

// logNow is the clock the test log cosigns with, so the timestamp can be
// checked exactly.
var logNow = time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC)

// openLog opens a real log on a temporary directory with its keys in
// memory, on the fixed clock, as the 5.1 tests do.
func openLog(t *testing.T) *tessera.Log {
	t.Helper()
	l, err := tessera.Open(context.Background(), tessera.Options{
		Dir: t.TempDir(), Prefix: logPrefix, Scope: "public",
		Now: func() time.Time { return logNow },
	})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, l.Close(context.Background())) })
	return l
}

// read fetches path on the API's host and returns the response with its
// body read.
func read(t *testing.T, h http.Handler, method, path string) (*http.Response, []byte) {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	req.Host = "registry.example.test"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	resp := rec.Result()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp, body
}

// errorBody decodes the error shape.
func errorBody(t *testing.T, body []byte) generated.ErrorResponse {
	t.Helper()
	var e generated.ErrorResponse
	require.NoError(t, json.Unmarshal(body, &e), "body: %s", body)
	return e
}

// TestLogReadSurface is the server side of step 5.2: the checkpoint,
// the policy document, the tiles and the entry bundles under the log
// path, with the headers a relying party's cache follows, and the
// refusals.
func TestLogReadSurface(t *testing.T) {
	l := openLog(t)
	r, _ := newRegistry(t, "agents.example.test", "example.test")
	h := New(Deps{Authenticator: Anonymous{}, Registry: r, Log: l})

	t.Run("policy document", func(t *testing.T) {
		resp, body := read(t, h, http.MethodGet, "/log/dnsid-policy")
		require.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, "text/plain; charset=utf-8", resp.Header.Get("Content-Type"))
		assert.Equal(t, "public, max-age=300", resp.Header.Get("Cache-Control"))
		assert.Equal(t, l.PolicyDocument(), body)
		_, err := c2sptlog.ParsePolicy(body)
		assert.NoError(t, err, "dnsid-go parses the document")
	})

	t.Run("checkpoint", func(t *testing.T) {
		_, doc := read(t, h, http.MethodGet, "/log/dnsid-policy")
		policy, err := c2sptlog.ParsePolicy(doc)
		require.NoError(t, err)
		resp, body := read(t, h, http.MethodGet, "/log/checkpoint")
		require.Equalf(t, http.StatusOK, resp.StatusCode, "body: %s", body)
		assert.Equal(t, "text/plain; charset=utf-8", resp.Header.Get("Content-Type"))
		assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
		cp, _, n, err := formatlog.ParseCheckpoint(body, logOrigin, policy.LogVerifier, policy.WitnessVerifiers...)
		require.NoError(t, err, "the checkpoint parses with the log key and the witness key the policy names")
		assert.Equal(t, uint64(0), cp.Size)
		require.Len(t, n.Sigs, 2)
		stamp, err := formatnote.CoSigV1Timestamp(n.Sigs[1])
		require.NoError(t, err)
		assert.True(t, stamp.Equal(logNow), "the cosignature carries the time of the read")
	})

	index, err := l.Append(context.Background(), []byte(`{"kind":"dnsid.lifecycle"}`))
	require.NoError(t, err)
	require.Equal(t, uint64(0), index)

	t.Run("entry bundle", func(t *testing.T) {
		want, err := l.ReadEntryBundle(context.Background(), 0, 1)
		require.NoError(t, err)
		resp, body := read(t, h, http.MethodGet, "/log/tile/entries/000.p/1")
		require.Equalf(t, http.StatusOK, resp.StatusCode, "body: %s", body)
		assert.Equal(t, "application/octet-stream", resp.Header.Get("Content-Type"))
		assert.Equal(t, "public, max-age=31536000, immutable", resp.Header.Get("Cache-Control"))
		assert.Equal(t, want, body)
	})

	t.Run("partial tile", func(t *testing.T) {
		want, err := l.ReadTile(context.Background(), 0, 0, 1)
		require.NoError(t, err)
		resp, body := read(t, h, http.MethodGet, "/log/tile/0/000.p/1")
		require.Equalf(t, http.StatusOK, resp.StatusCode, "body: %s", body)
		assert.Equal(t, "application/octet-stream", resp.Header.Get("Content-Type"))
		assert.Equal(t, "public, max-age=31536000, immutable", resp.Header.Get("Cache-Control"))
		assert.Equal(t, want, body)
		assert.Len(t, body, 32, "one leaf hash")
	})

	t.Run("checkpoint after the append", func(t *testing.T) {
		_, doc := read(t, h, http.MethodGet, "/log/dnsid-policy")
		policy, err := c2sptlog.ParsePolicy(doc)
		require.NoError(t, err)
		_, body := read(t, h, http.MethodGet, "/log/checkpoint")
		cp, _, _, err := formatlog.ParseCheckpoint(body, logOrigin, policy.LogVerifier, policy.WitnessVerifiers...)
		require.NoError(t, err)
		assert.Equal(t, uint64(1), cp.Size)
	})

	for name, path := range map[string]string{
		"a full tile the log does not have":     "/log/tile/0/000",
		"a level the log does not have":         "/log/tile/1/000",
		"an entry bundle the log does not have": "/log/tile/entries/001.p/1",
		"an index that does not parse":          "/log/tile/0/abc",
		"a width that does not parse":           "/log/tile/0/000.p/0",
		"a level that does not parse":           "/log/tile/64/000",
		"an entry index that does not parse":    "/log/tile/entries/x1/000",
	} {
		t.Run(name, func(t *testing.T) {
			resp, body := read(t, h, http.MethodGet, path)
			require.Equal(t, http.StatusNotFound, resp.StatusCode)
			assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
			e := errorBody(t, body)
			assert.Equal(t, codeNotFound, e.Error)
			assert.Contains(t, e.Message, path)
		})
	}

	for _, path := range []string{"/log/checkpoint", "/log/dnsid-policy", "/log/tile/0/000.p/1", "/log/tile/entries/000.p/1"} {
		t.Run("POST "+path, func(t *testing.T) {
			resp, body := read(t, h, http.MethodPost, path)
			require.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode)
			assert.Equal(t, "GET", resp.Header.Get("Allow"))
			assert.Equal(t, codeMethodNotAllowed, errorBody(t, body).Error)
		})
	}

	t.Run("no principal needed", func(t *testing.T) {
		denied := New(Deps{Registry: r, Log: l})
		resp, _ := read(t, denied, http.MethodGet, "/log/checkpoint")
		assert.Equal(t, http.StatusOK, resp.StatusCode)
	})

	t.Run("an agent's host serves no log", func(t *testing.T) {
		fqdn := registerAgent(t, h)
		resp := serveOn(t, h, fqdn, "/log/checkpoint")
		defer resp.Body.Close()
		require.Equal(t, http.StatusNotFound, resp.StatusCode)
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		e := errorBody(t, body)
		assert.Equal(t, codeNotFound, e.Error)
		assert.Equal(t, "no such document on "+fqdn, e.Message)
	})
}

// TestLogUnavailable checks a server built with no log: every log route
// answers 503 log_unavailable in the error shape, and a method other
// than GET is still 405.
func TestLogUnavailable(t *testing.T) {
	h := New(Deps{Authenticator: Anonymous{}})
	for _, path := range []string{"/log/checkpoint", "/log/dnsid-policy", "/log/tile/0/000", "/log/tile/entries/000"} {
		t.Run(path, func(t *testing.T) {
			resp, body := read(t, h, http.MethodGet, path)
			require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
			assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
			assert.Equal(t, codeLogUnavailable, errorBody(t, body).Error)
		})
	}
	resp, _ := read(t, h, http.MethodPost, "/log/checkpoint")
	assert.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode)
}
