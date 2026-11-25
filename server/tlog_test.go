// Copyright 2026 Known Systems AI, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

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
	tlogPrefix = "https://registry.example.test/tlog"
	tlogOrigin = "registry.example.test/tlog"
)

// tlogNow is the clock the test log cosigns with, so the timestamp can be
// checked exactly.
var tlogNow = time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC)

// openTLog opens a real log on a temporary directory with its keys in
// memory, on the fixed clock, as the 5.1 tests do.
func openTLog(t *testing.T) *tessera.Log {
	t.Helper()
	l, err := tessera.Open(context.Background(), tessera.Options{
		Dir: t.TempDir(), Prefix: tlogPrefix, Scope: "public",
		Now: func() time.Time { return tlogNow },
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

// TestTLogReadSurface is the server side of step 5.2: the checkpoint,
// the policy document, the tiles and the entry bundles under the log
// path, with the headers a relying party's cache follows. The core
// suite's tlog-read-surface feature checks the 404 and 405 refusals.
func TestTLogReadSurface(t *testing.T) {
	l := openTLog(t)
	r, _ := newRegistry(t, "agents.example.test", "example.test")
	h := New(Deps{Authenticator: anonymous, Registry: r, TransparencyLog: l})

	t.Run("policy document", func(t *testing.T) {
		resp, body := read(t, h, http.MethodGet, "/tlog/dnsid-policy")
		require.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, "text/plain; charset=utf-8", resp.Header.Get("Content-Type"))
		assert.Equal(t, "public, max-age=300", resp.Header.Get("Cache-Control"))
		assert.Equal(t, l.PolicyDocument(), body)
		_, err := c2sptlog.ParsePolicy(body)
		assert.NoError(t, err, "dnsid-go parses the document")
	})

	t.Run("checkpoint", func(t *testing.T) {
		_, doc := read(t, h, http.MethodGet, "/tlog/dnsid-policy")
		policy, err := c2sptlog.ParsePolicy(doc)
		require.NoError(t, err)
		resp, body := read(t, h, http.MethodGet, "/tlog/checkpoint")
		require.Equalf(t, http.StatusOK, resp.StatusCode, "body: %s", body)
		assert.Equal(t, "text/plain; charset=utf-8", resp.Header.Get("Content-Type"))
		assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
		cp, _, n, err := formatlog.ParseCheckpoint(body, tlogOrigin, policy.LogVerifier, policy.WitnessVerifiers...)
		require.NoError(t, err, "the checkpoint parses with the log key and the witness key the policy names")
		assert.Equal(t, uint64(0), cp.Size)
		require.Len(t, n.Sigs, 2)
		stamp, err := formatnote.CoSigV1Timestamp(n.Sigs[1])
		require.NoError(t, err)
		assert.True(t, stamp.Equal(tlogNow), "the cosignature carries the time of the read")
	})

	index, err := l.Append(context.Background(), []byte(`{"kind":"dnsid.lifecycle"}`))
	require.NoError(t, err)
	require.Equal(t, uint64(0), index)

	t.Run("entry bundle", func(t *testing.T) {
		want, err := l.ReadEntryBundle(context.Background(), 0, 1)
		require.NoError(t, err)
		resp, body := read(t, h, http.MethodGet, "/tlog/tile/entries/000.p/1")
		require.Equalf(t, http.StatusOK, resp.StatusCode, "body: %s", body)
		assert.Equal(t, "application/octet-stream", resp.Header.Get("Content-Type"))
		assert.Equal(t, "public, max-age=31536000, immutable", resp.Header.Get("Cache-Control"))
		assert.Equal(t, want, body)
	})

	t.Run("partial tile", func(t *testing.T) {
		want, err := l.ReadTile(context.Background(), 0, 0, 1)
		require.NoError(t, err)
		resp, body := read(t, h, http.MethodGet, "/tlog/tile/0/000.p/1")
		require.Equalf(t, http.StatusOK, resp.StatusCode, "body: %s", body)
		assert.Equal(t, "application/octet-stream", resp.Header.Get("Content-Type"))
		assert.Equal(t, "public, max-age=31536000, immutable", resp.Header.Get("Cache-Control"))
		assert.Equal(t, want, body)
		assert.Len(t, body, 32, "one leaf hash")
	})

	t.Run("checkpoint after the append", func(t *testing.T) {
		_, doc := read(t, h, http.MethodGet, "/tlog/dnsid-policy")
		policy, err := c2sptlog.ParsePolicy(doc)
		require.NoError(t, err)
		_, body := read(t, h, http.MethodGet, "/tlog/checkpoint")
		cp, _, _, err := formatlog.ParseCheckpoint(body, tlogOrigin, policy.LogVerifier, policy.WitnessVerifiers...)
		require.NoError(t, err)
		assert.Equal(t, uint64(1), cp.Size)
	})

	t.Run("no principal needed", func(t *testing.T) {
		denied := New(Deps{Registry: r, TransparencyLog: l})
		resp, _ := read(t, denied, http.MethodGet, "/tlog/checkpoint")
		assert.Equal(t, http.StatusOK, resp.StatusCode)
	})

	t.Run("an agent's host serves no log", func(t *testing.T) {
		fqdn := registerAgent(t, h)
		resp := serveOn(t, h, fqdn, "/tlog/checkpoint")
		defer resp.Body.Close()
		require.Equal(t, http.StatusNotFound, resp.StatusCode)
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		e := errorBody(t, body)
		assert.Equal(t, "not_found", e.Error)
		assert.Equal(t, "no such document on "+fqdn, e.Message)
	})
}

// TestTLogUnavailable checks a server built with no log: every log route
// answers 503 tlog_unavailable in the error shape.
func TestTLogUnavailable(t *testing.T) {
	h := New(Deps{Authenticator: anonymous})
	for _, path := range []string{"/tlog/checkpoint", "/tlog/dnsid-policy", "/tlog/tile/0/000", "/tlog/tile/entries/000"} {
		t.Run(path, func(t *testing.T) {
			resp, body := read(t, h, http.MethodGet, path)
			require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
			assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
			assert.Equal(t, "tlog_unavailable", errorBody(t, body).Error)
		})
	}
}
