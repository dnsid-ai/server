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
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/components/store/sqlite"
	"github.com/dnsid-ai/server/components/tlog/tessera"
	dnsidcrypto "github.com/dnsid-ai/server/crypto"
	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/server/generated"
	"github.com/dnsid-ai/server/testkeys"
)

// issuanceLog is the log an issuance test hands both the registry and
// the server: tessera's, or a wrapper around it.
type issuanceLog interface {
	registry.TransparencyLog
	TransparencyLogReader
}

// heldLog blocks Append until release and optionally fails it.
type heldLog struct {
	*tessera.Log
	started, release chan struct{}
	err              error
}

type heldJournal struct {
	registry.Journal
	started, release chan struct{}
}

func (j *heldJournal) Put(ctx context.Context, entry *registry.PendingEntry) error {
	j.started <- struct{}{}
	<-j.release
	return j.Journal.Put(ctx, entry)
}

func (l *heldLog) Append(ctx context.Context, entry []byte) (uint64, error) {
	l.started <- struct{}{}
	<-l.release
	if l.err != nil {
		return 0, l.err
	}
	return l.Log.Append(ctx, entry)
}

// The agent the issuance tests register, under the ed25519-a key.
const issuanceFQDN = "abababababababab.agents.example.test"

// issuanceServer is a server over a registry with a fresh entity key and
// the given log, with one agent registered in PROVISIONING.
func issuanceServer(t *testing.T, l issuanceLog) (http.Handler, *registry.Registry, *sqlite.Store) {
	t.Helper()
	return issuanceServerWith(t, l, ErrorCodes{})
}

// issuanceServerWith is issuanceServer answering with the profile codes.
func issuanceServerWith(t *testing.T, l issuanceLog, codes ErrorCodes, journals ...registry.Journal) (http.Handler, *registry.Registry, *sqlite.Store) {
	t.Helper()
	store, err := sqlite.Open(sqlite.Memory)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	opts := registry.Options{
		Zone: "agents.example.test", Entity: "example.test", ExternalURL: "https://registry.example.test",
		Now: func() time.Time { return t0 }, Rand: strings.NewReader(strings.Repeat("\xab", 1024)),
		TransparencyLog: l,
	}
	if len(journals) > 0 {
		opts.Journal = journals[0]
	}
	r, err := newWithDefaults(t, store, opts)
	require.NoError(t, err)
	h := New(Deps{Authenticator: anonymous, Registry: r, TransparencyLog: l, ErrorCodes: codes})
	require.Equal(t, issuanceFQDN, registerAgent(t, h))
	return h, r, store
}

// postEntry posts body to the agent's route under /v2/agent/{fqdn}/ and
// returns the response with its body read, checked against the contract.
func postEntry(t *testing.T, h http.Handler, fqdn, route string, body []byte) (*http.Response, []byte) {
	t.Helper()
	return postEntryWith(t, context.Background(), h, fqdn, route, body)
}

// postEntryWith is postEntry with the request's context.
func postEntryWith(t *testing.T, ctx context.Context, h http.Handler, fqdn, route string, body []byte) (*http.Response, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/v2/agent/"+fqdn+"/"+route, reader)
	req.Host = "registry.example.test"
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp := serve(t, h, req)
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp, raw
}

// getPrepared reads the prepare route for fqdn and returns the response
// with its body read, checked against the contract.
func getPrepared(t *testing.T, h http.Handler, fqdn string) (*http.Response, []byte) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/v2/agent/"+fqdn+"/prepare/issuance", nil)
	req.Host = "registry.example.test"
	resp := serve(t, h, req)
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp, raw
}

// prepare reads the prepare route for the agent's entry and returns the
// bytes and the log reference they name, expecting 200.
func prepare(t *testing.T, h http.Handler) ([]byte, string) {
	t.Helper()
	resp, body := getPrepared(t, h, issuanceFQDN)
	require.Equalf(t, http.StatusOK, resp.StatusCode, "body: %s", body)
	return body, entryLR(t, body)
}

// entryLR is the lr member of an entry: the stream it names.
func entryLR(t *testing.T, entry []byte) string {
	t.Helper()
	var envelope struct {
		LR string `json:"lr"`
	}
	require.NoError(t, json.Unmarshal(entry, &envelope))
	return envelope.LR
}

// countersign adds the agent's countersignature with the ed25519-a key
// through dnsid-go.
func countersign(t *testing.T, lr string, prepared []byte) []byte {
	t.Helper()
	path := filepath.Join(t.TempDir(), "operational.json")
	require.NoError(t, os.WriteFile(path, testkeys.JWK(t, "ed25519-a-private"), 0o600))
	kp, err := dnsid.NewLocalKeyProvider(path)
	require.NoError(t, err)
	client, err := c2sptlog.New(lr)
	require.NoError(t, err)
	event, err := client.ParsePreparedEvent(prepared)
	require.NoError(t, err)
	event, err = client.SignPreparedEvent(context.Background(), event, c2sptlog.SignerOperationalCountersignature, kp)
	require.NoError(t, err)
	entry, err := client.PreparedEntryBytes(context.Background(), event)
	require.NoError(t, err)
	return entry
}

// eventID is the logical event ID of entry, an entry of the stream lr.
func eventID(t *testing.T, lr string, entry []byte) string {
	t.Helper()
	client, err := c2sptlog.New(lr)
	require.NoError(t, err)
	prepared, err := client.ParsePreparedEvent(entry)
	require.NoError(t, err)
	return c2sptlog.EventID(prepared.SignedBytes())
}

// runRegistry runs r's background appends until the test ends.
func runRegistry(t *testing.T, r *registry.Registry) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.Run(ctx, time.Hour)
	}()
	t.Cleanup(func() { cancel(); <-done })
}

// waitLogged polls the agent's status until its chain head is the
// ISSUANCE and its DNS is no longer pending.
func waitLogged(t *testing.T, h http.Handler) {
	t.Helper()
	require.Eventually(t, func() bool {
		req := httptest.NewRequest(http.MethodGet, "/v2/agent/"+issuanceFQDN+"/status", nil)
		req.Host = "registry.example.test"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var detail generated.Agent
		return json.Unmarshal(rec.Body.Bytes(), &detail) == nil && detail.ChainHead != nil &&
			detail.ChainHead.Type == generated.LogEventTypeISSUANCE && detail.Dns != generated.DNSStatePending
	}, 5*time.Second, 10*time.Millisecond)
}

func agentStatus(t *testing.T, h http.Handler) generated.Agent {
	t.Helper()
	resp := serveOn(t, h, "registry.example.test", "/v2/agent/"+issuanceFQDN+"/status")
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var detail generated.Agent
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&detail))
	return detail
}

// TestIssuanceRoutes is the done-when check on the server side: the
// prepare route answers the entity-signed entry for the record's stream,
// the events route takes it back countersigned and answers 202
// queued, the resume appends it and moves the agent to ACTIVE, the same
// bytes then answer 200 logged, and each route replays with or without
// the deprecated key.
func TestIssuanceRoutes(t *testing.T) {
	l := openTLog(t)
	h, r, store := issuanceServer(t, l)

	resp, prepared := getPrepared(t, h, issuanceFQDN)
	require.Equalf(t, http.StatusOK, resp.StatusCode, "body: %s", prepared)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
	lr := entryLR(t, prepared)
	assert.Equal(t, agentStatus(t, h).Record.Lr, lr, "the entry names the published log reference")
	client, err := c2sptlog.New(lr)
	require.NoError(t, err)
	event, err := client.ParsePreparedEvent(prepared)
	require.NoError(t, err, "dnsid-go accepts the body as a prepared entry")
	parsed, err := event.Event()
	require.NoError(t, err)
	assert.Equal(t, dnsidlog.LogEventIssuance, parsed.Type)
	assert.Equal(t, issuanceFQDN, parsed.Domain)
	assert.Equal(t, "example.test", parsed.GovernanceID)
	assert.Equal(t, r.EntityKey().KID(), parsed.InitialEntityKid)
	assert.Equal(t, testkeys.Thumbprint(t, "ed25519-a"), parsed.InitialOperationalThumbprint)

	t.Run("prepare is a read", func(t *testing.T) {
		resp, again := getPrepared(t, h, issuanceFQDN)
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, prepared, again)
		resp, body := postEntry(t, h, issuanceFQDN, "prepare/issuance", nil)
		assert.Equalf(t, http.StatusMethodNotAllowed, resp.StatusCode, "body: %s", body)
	})

	entry := countersign(t, lr, prepared)
	resp, body := postEntry(t, h, issuanceFQDN, "events", entry)
	require.Equalf(t, http.StatusAccepted, resp.StatusCode, "body: %s", body)
	var queued generated.SubmissionResult
	require.NoError(t, json.Unmarshal(body, &queued))
	assert.Equal(t, generated.SubmissionStateQueued, queued.State)
	assert.Equal(t, dnsidcrypto.EntryHash(entry), queued.EntryHash)
	assert.Nil(t, queued.Index)
	assert.NotContains(t, string(body), `"index"`)
	assert.NotContains(t, string(body), `"event_ref"`)
	assert.Equal(t, []string{"ISSUANCE"}, pendingTypes(agentStatus(t, h)))

	runRegistry(t, r)
	waitLogged(t, h)
	resp, body = postEntry(t, h, issuanceFQDN, "events", entry)
	require.Equalf(t, http.StatusOK, resp.StatusCode, "body: %s", body)
	var result generated.SubmissionResult
	require.NoError(t, json.Unmarshal(body, &result))
	assert.Equal(t, generated.SubmissionStateLogged, result.State)
	assert.Equal(t, dnsidcrypto.EntryHash(entry), result.EntryHash)
	require.NotNil(t, result.Index)
	assert.Equal(t, uint64(0), *result.Index)
	require.NotNil(t, result.EventRef)
	assert.Equal(t, lr+"@0", *result.EventRef)
	assert.Nil(t, result.KeyId, "an ISSUANCE names no key_id")

	detail := agentStatus(t, h)
	assert.Equal(t, generated.AgentStateACTIVE, detail.State)
	assert.Equal(t, generated.AgentStateACTIVE, detail.State)
	assert.Equal(t, generated.DNSStatePublished, detail.Dns)
	_, doc, _ := fetchStatus(t, h, "registry.example.test", issuanceFQDN)
	assert.Equal(t, dnsid.AgentStateActive, doc.State, "the su document follows")
	bundle, err := l.ReadEntryBundle(context.Background(), 0, 1)
	require.NoError(t, err)
	assert.True(t, bytes.HasSuffix(bundle, entry), "the entry is in the log")

	t.Run("events replays", func(t *testing.T) {
		resp, again := postEntry(t, h, issuanceFQDN, "events", entry)
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.JSONEq(t, string(body), string(again))
	})
	t.Run("another entry after acceptance", func(t *testing.T) {
		resp, body := postEntry(t, h, issuanceFQDN, "events", []byte(`{}`))
		assert.Equal(t, http.StatusUnprocessableEntity, resp.StatusCode)
		assert.Equal(t, "preparation_mismatch", errorBody(t, body).Error)
	})
	t.Run("prepare after acceptance is refused", func(t *testing.T) {
		resp, body := getPrepared(t, h, issuanceFQDN)
		assert.Equal(t, http.StatusConflict, resp.StatusCode)
		assert.Equal(t, "wrong_state", errorBody(t, body).Error)
	})
	t.Run("the stored agent", func(t *testing.T) {
		agent, err := store.GetAgent(context.Background(), issuanceFQDN)
		require.NoError(t, err)
		assert.Equal(t, dnsidlog.AgentStateActive, agent.State)
		assert.NotNil(t, agent.Head, "the head is the ISSUANCE")
	})
}

// TestIssuanceRoutesRefuse: every refusal of the two routes, each with
// its status and code, each checked against the contract.
func TestIssuanceRoutesRefuse(t *testing.T) {
	fresh := func(t *testing.T) (http.Handler, *registry.Registry, *sqlite.Store, []byte, string) {
		t.Helper()
		h, r, store := issuanceServer(t, openTLog(t))
		prepared, lr := prepare(t, h)
		return h, r, store, prepared, lr
	}
	refused := func(t *testing.T, resp *http.Response, body []byte, status int, code string) {
		t.Helper()
		assert.Equalf(t, status, resp.StatusCode, "body: %s", body)
		assert.Equal(t, code, errorBody(t, body).Error)
	}

	t.Run("prepare", func(t *testing.T) {
		h, r, store, _, _ := fresh(t)
		resp, body := getPrepared(t, h, "nobody.agents.example.test")
		refused(t, resp, body, http.StatusNotFound, "not_found")
		resp, body = getPrepared(t, h, "not%20a%20name")
		refused(t, resp, body, http.StatusNotFound, "not_found")

		putInState(t, r, store, issuanceFQDN, dnsidlog.AgentStateRevoked)
		resp, body = getPrepared(t, h, issuanceFQDN)
		assert.Equalf(t, http.StatusOK, resp.StatusCode, "the entry is answered whatever the state; body: %s", body)
	})

	t.Run("events", func(t *testing.T) {
		h, r, store, prepared, lr := fresh(t)
		entry := countersign(t, lr, prepared)

		resp, body := postEntry(t, h, issuanceFQDN, "events", []byte("entry"))
		refused(t, resp, body, http.StatusBadRequest, "bad_request")
		resp, body = postEntry(t, h, issuanceFQDN, "events", nil)
		refused(t, resp, body, http.StatusBadRequest, "bad_request")
		resp, body = postEntry(t, h, issuanceFQDN, "events", []byte(`{"pad":"`+strings.Repeat("x", maxEntryBytes)+`"}`))
		refused(t, resp, body, http.StatusBadRequest, "bad_request")
		resp, body = postEntry(t, h, "nobody.agents.example.test", "events", entry)
		refused(t, resp, body, http.StatusNotFound, "not_found")
		resp, body = postEntry(t, h, issuanceFQDN, "events", []byte(`{}`))
		refused(t, resp, body, http.StatusUnprocessableEntity, "invalid_entry")
		resp, body = postEntry(t, h, issuanceFQDN, "events", prepared)
		refused(t, resp, body, http.StatusUnprocessableEntity, "signature_invalid")

		var envelope map[string]any
		require.NoError(t, json.Unmarshal(entry, &envelope))
		envelope["ts"] = int64(envelope["ts"].(float64)) - 1
		tampered, err := json.Marshal(envelope)
		require.NoError(t, err)
		resp, body = postEntry(t, h, issuanceFQDN, "events", tampered)
		refused(t, resp, body, http.StatusUnprocessableEntity, "signature_invalid")

		resp, body = postEntry(t, h, issuanceFQDN, "events", otherEntity(t, entry))
		refused(t, resp, body, http.StatusUnprocessableEntity, "preparation_mismatch")

		require.NoError(t, json.Unmarshal(entry, &envelope))
		envelope["type"] = string(dnsidlog.LogEventKeyRotation)
		rotation, err := json.Marshal(envelope)
		require.NoError(t, err)
		resp, body = postEntry(t, h, issuanceFQDN, "events", rotation)
		refused(t, resp, body, http.StatusUnprocessableEntity, "invalid_entry")

		agent, err := store.GetAgent(context.Background(), issuanceFQDN)
		require.NoError(t, err)
		assert.Equal(t, dnsidlog.AgentStateProvisioning, agent.State, "nothing moved")
		assert.Nil(t, agent.Head)

		putInState(t, r, store, issuanceFQDN, dnsidlog.AgentStateRevoked)
		resp, body = postEntry(t, h, issuanceFQDN, "events", entry)
		refused(t, resp, body, http.StatusConflict, "wrong_state")
	})

	t.Run("events under legacy", func(t *testing.T) {
		h, _, _ := issuanceServerWith(t, openTLog(t), legacyCodes(t))
		prepared, lr := prepare(t, h)
		other := otherEntity(t, countersign(t, lr, prepared))
		for body, code := range map[string]string{`{}`: "TLOG_INVALID_ENTRY", string(other): "TLOG_PREPARATION_MISMATCH"} {
			e := submitRefused(t, h, []byte(body))
			assert.Equal(t, http.StatusUnprocessableEntity, e.StatusCode)
			assert.Equal(t, code, e.Code)
			assert.False(t, e.RetrySameEntry(), code)
			assert.Equal(t, dnsid.SubmissionStateRejected, e.SubmissionState(), code)
		}
	})

	t.Run("events while the agent is held and during the append", func(t *testing.T) {
		run := func(t *testing.T, codes ErrorCodes) *dnsid.RegistryAPIError {
			l := &heldLog{Log: openTLog(t), started: make(chan struct{}, 1), release: make(chan struct{})}
			j := &heldJournal{Journal: registry.NewMemoryJournal(), started: make(chan struct{}, 1), release: make(chan struct{})}
			h, r, _ := issuanceServerWith(t, l, codes, j)
			resp, prepared := getPrepared(t, h, issuanceFQDN)
			require.Equal(t, http.StatusOK, resp.StatusCode)
			entry := countersign(t, entryLR(t, prepared), prepared)

			first := make(chan int)
			go func() {
				resp, _ := postEntry(t, h, issuanceFQDN, "events", entry)
				first <- resp.StatusCode
			}()
			<-j.started
			ended, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cancel()
			resp, body := postEntryWith(t, ended, h, issuanceFQDN, "events", entry)
			busy := sdkError(t, resp.StatusCode, body)
			waited := make(chan int)
			go func() {
				resp, _ := postEntry(t, h, issuanceFQDN, "events", entry)
				waited <- resp.StatusCode
			}()
			close(j.release)
			require.Equal(t, http.StatusAccepted, <-first)
			assert.Equal(t, http.StatusAccepted, <-waited, "a submit waits for the agent, then answers the bytes journaled")

			runRegistry(t, r)
			<-l.started
			resp, body = postEntry(t, h, issuanceFQDN, "events", entry)
			assert.Equalf(t, http.StatusAccepted, resp.StatusCode, "the same bytes during the append; body: %s", body)
			close(l.release)
			waitLogged(t, h)
			resp, body = postEntry(t, h, issuanceFQDN, "events", entry)
			assert.Equalf(t, http.StatusOK, resp.StatusCode, "body: %s", body)
			return busy
		}

		busy := run(t, ErrorCodes{})
		assert.Equal(t, http.StatusServiceUnavailable, busy.StatusCode)
		assert.Equal(t, "submission_busy", busy.Code, "the request ended while the agent was held")

		t.Run("legacy", func(t *testing.T) {
			assertRetrySame(t, run(t, legacyCodes(t)), http.StatusServiceUnavailable, "TLOG_SUBMISSION_BUSY", dnsid.SubmissionStatePending)
		})
	})

	t.Run("events while the log does not answer", func(t *testing.T) {
		l := &flakyLog{Log: openTLog(t), sizeErr: assert.AnError, appendErr: assert.AnError, findErr: assert.AnError}
		h, _, store := issuanceServer(t, l)
		resp, prepared := getPrepared(t, h, issuanceFQDN)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		entry := countersign(t, entryLR(t, prepared), prepared)
		resp, body := postEntry(t, h, issuanceFQDN, "events", entry)
		assert.Equalf(t, http.StatusAccepted, resp.StatusCode, "acceptance does not wait on the log: %s", body)
		agent, err := store.GetAgent(context.Background(), issuanceFQDN)
		require.NoError(t, err)
		assert.Nil(t, agent.Head, "accepted, but not included yet")
	})

	t.Run("a principal is required", func(t *testing.T) {
		h := New(Deps{Registry: issuanceRegistryOnly(t)})
		resp, _ := getPrepared(t, h, issuanceFQDN)
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
		resp, _ = postEntry(t, h, issuanceFQDN, "events", []byte(`{}`))
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	})

	t.Run("without a registry", func(t *testing.T) {
		h := New(Deps{Authenticator: anonymous})
		resp, _ := getPrepared(t, h, issuanceFQDN)
		assert.Equal(t, http.StatusInternalServerError, resp.StatusCode)
		resp, _ = postEntry(t, h, issuanceFQDN, "events", []byte(`{}`))
		assert.Equal(t, http.StatusInternalServerError, resp.StatusCode)
	})
}

// TestSubmitLogUnavailableLogs: a refused submit logs nothing, and a replay
// whose readback fails answers 503 tlog_unavailable and logs its cause.
func TestSubmitLogUnavailableLogs(t *testing.T) {
	l := &flakyLog{Log: openTLog(t)}
	_, r, _ := issuanceServer(t, l)
	logger, logs := textLogger()
	h := New(Deps{Authenticator: anonymous, Registry: r, TransparencyLog: l, Logger: logger})
	resp, prepared := getPrepared(t, h, issuanceFQDN)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	entry := countersign(t, entryLR(t, prepared), prepared)

	resp, _ = postEntry(t, h, issuanceFQDN, "events", []byte(`{}`))
	require.Equal(t, http.StatusUnprocessableEntity, resp.StatusCode)
	assert.Empty(t, logs.String(), "a 4xx logs nothing")

	resp, _ = postEntry(t, h, issuanceFQDN, "events", entry)
	require.Equal(t, http.StatusAccepted, resp.StatusCode)
	left, err := r.ResumePending(context.Background())
	require.NoError(t, err)
	require.Empty(t, left)

	l.findErr = assert.AnError
	resp, body := postEntry(t, h, issuanceFQDN, "events", entry)
	require.Equalf(t, http.StatusServiceUnavailable, resp.StatusCode, "body: %s", body)
	assert.Equal(t, "tlog_unavailable", errorBody(t, body).Error)
	line := logs.String()
	assert.True(t, strings.HasPrefix(line, `level=ERROR msg="request failed" method=POST path=/v2/agent/`+issuanceFQDN+`/events status=503 error=`), line)
	assert.Contains(t, line, assert.AnError.Error())
	assert.Equal(t, 1, strings.Count(line, "\n"), "one line")
}

// issuanceRegistryOnly is a registry with a log and no server, for the
// authentication check.
func issuanceRegistryOnly(t *testing.T) *registry.Registry {
	t.Helper()
	_, r, _ := issuanceServer(t, openTLog(t))
	return r
}

// sdkError is a refusal as dnsid-go's registry client reads it.
func sdkError(t *testing.T, status int, body []byte) *dnsid.RegistryAPIError {
	t.Helper()
	e := &dnsid.RegistryAPIError{StatusCode: status}
	require.NoErrorf(t, json.Unmarshal(body, e), "body: %s", body)
	return e
}

// submitRefused submits entry to the events route and returns the
// refusal as sdkError reads it.
func submitRefused(t *testing.T, h http.Handler, entry []byte) *dnsid.RegistryAPIError {
	t.Helper()
	resp, body := postEntry(t, h, issuanceFQDN, "events", entry)
	return sdkError(t, resp.StatusCode, body)
}

// assertRetrySame checks that dnsid-go classifies e as a submission to
// retry with the same bytes, in state.
func assertRetrySame(t *testing.T, e *dnsid.RegistryAPIError, status int, code string, state dnsid.SubmissionState) {
	t.Helper()
	assert.Equal(t, status, e.StatusCode)
	assert.Equal(t, code, e.Code)
	assert.True(t, e.RetrySameEntry(), code)
	assert.True(t, e.Transient(), code)
	assert.Equal(t, state, e.SubmissionState(), code)
}

// otherEntity is entry naming another entity as its gi, its signatures
// left as they were.
func otherEntity(t *testing.T, entry []byte) []byte {
	t.Helper()
	var envelope map[string]any
	require.NoError(t, json.Unmarshal(entry, &envelope))
	envelope["gi"] = "other.example.test"
	other, err := json.Marshal(envelope)
	require.NoError(t, err)
	return other
}

// TestSubmitKeyRotationRoute: a signed KEY_ROTATION answers 202, and once
// the registry has appended it the status names it as the head with its
// event ID, the agent is still ACTIVE with the new key, and the same bytes
// answer 200 naming it as key_id; the ISSUANCE sent again is then 409.
func TestSubmitKeyRotationRoute(t *testing.T) {
	h, r, _ := issuanceServer(t, openTLog(t))
	issuance := activateAgent(t, h, r)
	entry := signedRotation(t, h, "ed25519-a-private", "ed25519-c-private", nil)

	resp, body := postEntry(t, h, issuanceFQDN, "events", entry)
	require.Equalf(t, http.StatusAccepted, resp.StatusCode, "body: %s", body)
	var result generated.SubmissionResult
	require.NoError(t, json.Unmarshal(body, &result))
	assert.Equal(t, generated.SubmissionStateQueued, result.State)
	require.Eventually(t, func() bool {
		head := agentStatus(t, h).ChainHead
		return head != nil && head.Type == generated.LogEventTypeKEYROTATION
	}, 5*time.Second, 10*time.Millisecond)
	detail := agentStatus(t, h)
	assert.Equal(t, eventID(t, entryLR(t, entry), entry), detail.ChainHead.EventId)
	assert.Equal(t, uint64(1), detail.ChainHead.Seq)
	assert.Empty(t, detail.PendingEntries, "a row the head covers is not pending")
	assert.Equal(t, generated.AgentStateACTIVE, detail.State)
	agent, err := r.Get(context.Background(), issuanceFQDN)
	require.NoError(t, err)
	assert.Equal(t, testkeys.Thumbprint(t, "ed25519-c"), agent.OperationalKey.KID(), "the new key, whose kid is its thumbprint")

	resp, body = postEntry(t, h, issuanceFQDN, "events", entry)
	require.Equalf(t, http.StatusOK, resp.StatusCode, "body: %s", body)
	var logged generated.SubmissionResult
	require.NoError(t, json.Unmarshal(body, &logged))
	assert.Equal(t, generated.SubmissionStateLogged, logged.State)
	require.NotNil(t, logged.KeyId)
	assert.Equal(t, agent.OperationalKey.KID(), *logged.KeyId, "the new key's kid")

	resp, body = postEntry(t, h, issuanceFQDN, "events", issuance)
	assert.Equal(t, http.StatusConflict, resp.StatusCode, "the ISSUANCE once the stream has moved past it")
	assert.Equal(t, "wrong_state", errorCode(t, body))
	assert.Contains(t, errorBody(t, body).Message, "moved past this entry")
}

// TestSubmitKeyRotationRefused maps each refusal of a KEY_ROTATION to its
// status, code and message.
func TestSubmitKeyRotationRefused(t *testing.T) {
	cases := []struct {
		name     string
		entry    func(t *testing.T, h http.Handler, r *registry.Registry) []byte
		fqdn     string
		status   int
		code     string
		contains string
	}{
		{name: "the previous key alone", entry: func(t *testing.T, h http.Handler, _ *registry.Registry) []byte {
			return signedRotation(t, h, "ed25519-a-private", "", nil)
		}, status: http.StatusUnprocessableEntity, code: "signature_invalid"},
		{name: "before the ISSUANCE", entry: func(t *testing.T, h http.Handler, _ *registry.Registry) []byte {
			return signedRotation(t, h, "ed25519-a-private", "ed25519-c-private", func(e *dnsidlog.LogEvent, _ *c2sptlog.Chain) { e.Timestamp = t0.Add(-time.Hour) })
		}, status: http.StatusUnprocessableEntity, code: "invalid_entry"},
		{name: "another agent's", entry: func(t *testing.T, h http.Handler, _ *registry.Registry) []byte {
			return signedRotation(t, h, "ed25519-a-private", "ed25519-c-private", func(e *dnsidlog.LogEvent, _ *c2sptlog.Chain) { e.Domain = "cdcdcdcdcdcdcdcd.agents.example.test" })
		}, status: http.StatusUnprocessableEntity, code: "preparation_mismatch"},
		{name: "revoked", entry: func(t *testing.T, h http.Handler, r *registry.Registry) []byte {
			entry := signedRotation(t, h, "ed25519-a-private", "ed25519-c-private", nil)
			_, err := r.Revoke(context.Background(), issuanceFQDN, "", "keyCompromise")
			require.NoError(t, err)
			return entry
		}, status: http.StatusConflict, code: "wrong_state", contains: "REVOKED"},
		{name: "a stale key", entry: func(t *testing.T, h http.Handler, _ *registry.Registry) []byte {
			return signedRotation(t, h, "ed25519-a-private", "ed25519-c-private", func(e *dnsidlog.LogEvent, _ *c2sptlog.Chain) {
				e.PreviousOperationalThumbprint = testkeys.Thumbprint(t, "ed25519-b")
			})
		}, status: http.StatusConflict, code: "wrong_state", contains: "prepare the rotation again from the current key"},
		{name: "a stale chain", entry: func(t *testing.T, h http.Handler, _ *registry.Registry) []byte {
			return signedRotation(t, h, "ed25519-a-private", "ed25519-c-private", func(_ *dnsidlog.LogEvent, c *c2sptlog.Chain) { c.Sequence = 2 })
		}, status: http.StatusConflict, code: "wrong_state", contains: "before preparing it again"},
		{name: "unknown name", fqdn: "cdcdcdcdcdcdcdcd.agents.example.test", entry: func(t *testing.T, h http.Handler, _ *registry.Registry) []byte {
			return signedRotation(t, h, "ed25519-a-private", "ed25519-c-private", nil)
		}, status: http.StatusNotFound, code: "not_found"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h, r, _ := issuanceServer(t, openTLog(t))
			activateAgent(t, h, r)
			entry := c.entry(t, h, r)
			fqdn := issuanceFQDN
			if c.fqdn != "" {
				fqdn = c.fqdn
			}
			resp, body := postEntry(t, h, fqdn, "events", entry)
			require.Equalf(t, c.status, resp.StatusCode, "body: %s", body)
			got := errorBody(t, body)
			assert.Equal(t, c.code, got.Error)
			assert.Contains(t, got.Message, c.contains)
		})
	}
}

func mustAgent(t *testing.T, r *registry.Registry, fqdn string) *registry.Agent {
	t.Helper()
	agent, err := r.Get(context.Background(), fqdn)
	require.NoError(t, err)
	return agent
}

// putInState moves the stored agent to state through the transition
// table, ACTIVE first for a terminal state.
func putInState(t *testing.T, r *registry.Registry, store *sqlite.Store, fqdn string, state dnsidlog.AgentState) {
	t.Helper()
	agent := mustAgent(t, r, fqdn)
	require.NoError(t, agent.Transition(dnsidlog.AgentStateActive, t0))
	switch state {
	case dnsidlog.AgentStateActive:
	case dnsidlog.AgentStateRevoked:
		require.NoError(t, agent.Revoke("keyCompromise", t0))
	default:
		require.NoError(t, agent.Transition(state, t0))
	}
	require.NoError(t, store.UpdateAgent(context.Background(), agent))
}
