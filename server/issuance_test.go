package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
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
	"github.com/dnsid-ai/server/components/tlog/remote"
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

// postEntry posts body to one of the agent's log write routes with the
// given Idempotency-Key, which the server ignores, or none when key is
// empty, and returns the response with its body read, checked against
// the contract.
func postEntry(t *testing.T, h http.Handler, fqdn, route, key string, body []byte) (*http.Response, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/"+fqdn+"/tlog/"+route, reader)
	req.Host = "registry.example.test"
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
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
	req := httptest.NewRequest(http.MethodGet, "/api/v1/agent/"+fqdn+"/tlog/issuance/prepare", nil)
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

// waitAccepted polls the agent's status until its chain head is the
// ISSUANCE.
func waitAccepted(t *testing.T, h http.Handler) {
	t.Helper()
	require.Eventually(t, func() bool {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/agent/"+issuanceFQDN+"/status", nil)
		req.Host = "registry.example.test"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var detail generated.AgentDetail
		return json.Unmarshal(rec.Body.Bytes(), &detail) == nil && detail.ChainHead != nil &&
			detail.ChainHead.Type == generated.LogEventTypeISSUANCE
	}, 5*time.Second, 10*time.Millisecond)
}

func agentStatus(t *testing.T, h http.Handler) generated.AgentDetail {
	t.Helper()
	resp := serveOn(t, h, "registry.example.test", "/api/v1/agent/"+issuanceFQDN+"/status")
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var detail generated.AgentDetail
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&detail))
	return detail
}

// TestIssuanceRoutes is the done-when check on the server side: the
// prepare route answers the entity-signed entry for the record's stream,
// the events route takes it back countersigned and answers 202
// submitting, the resume appends it and moves the agent to READY, the same
// bytes then answer 200 accepted, and each route replays with or without
// the deprecated key.
func TestIssuanceRoutes(t *testing.T) {
	l := openTLog(t)
	h, r, store := issuanceServer(t, l)

	resp, prepared := getPrepared(t, h, issuanceFQDN)
	require.Equalf(t, http.StatusOK, resp.StatusCode, "body: %s", prepared)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
	lr := entryLR(t, prepared)
	assert.Equal(t, agentStatus(t, h).PublicationConfig.LogRef, lr, "the entry names the published log reference")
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
		resp, body := postEntry(t, h, issuanceFQDN, "issuance/prepare", "", nil)
		assert.Equalf(t, http.StatusMethodNotAllowed, resp.StatusCode, "body: %s", body)
	})

	entry := countersign(t, lr, prepared)
	resp, body := postEntry(t, h, issuanceFQDN, "events", "", entry)
	require.Equalf(t, http.StatusAccepted, resp.StatusCode, "body: %s", body)
	var submitting dnsid.SubmissionResult
	require.NoError(t, json.Unmarshal(body, &submitting), "dnsid-go reads the acknowledgement")
	assert.Equal(t, dnsid.SubmissionStateSubmitting, submitting.State)
	assert.Equal(t, dnsidcrypto.EntryHash(entry), submitting.EntryHash)
	assert.Nil(t, submitting.Index)
	assert.NotContains(t, string(body), `"index"`)
	assert.NotContains(t, string(body), `"lr"`)
	assert.Equal(t, "issuance_pending", record(agentStatus(t, h)))

	runRegistry(t, r)
	waitAccepted(t, h)
	resp, body = postEntry(t, h, issuanceFQDN, "events", "", entry)
	require.Equalf(t, http.StatusOK, resp.StatusCode, "body: %s", body)
	var result dnsid.SubmissionResult
	require.NoError(t, json.Unmarshal(body, &result), "dnsid-go reads the result")
	assert.Equal(t, dnsid.SubmissionStateAccepted, result.State)
	assert.Equal(t, dnsidcrypto.EntryHash(entry), result.EntryHash)
	require.NotNil(t, result.Index)
	assert.Equal(t, uint64(0), *result.Index)
	assert.Equal(t, lr+"@0", result.LogRef)
	assert.Empty(t, result.KeyID, "an ISSUANCE names no key_id")

	detail := agentStatus(t, h)
	assert.Equal(t, generated.RegistryStatusREADY, detail.Status)
	assert.Equal(t, generated.ProtocolStatus(dnsidlog.AgentStateActive), detail.ProtocolStatus.State)
	assert.True(t, detail.DnsPublished)
	_, doc, _ := fetchStatus(t, h, "registry.example.test", issuanceFQDN)
	assert.Equal(t, dnsid.AgentStateActive, doc.State, "the su document follows")
	bundle, err := l.ReadEntryBundle(context.Background(), 0, 1)
	require.NoError(t, err)
	assert.True(t, bytes.HasSuffix(bundle, entry), "the entry is in the log")

	t.Run("events replays", func(t *testing.T) {
		for _, key := range []string{"", "any key"} {
			resp, again := postEntry(t, h, issuanceFQDN, "events", key, entry)
			assert.Equalf(t, http.StatusOK, resp.StatusCode, "Idempotency-Key %q is ignored", key)
			assert.JSONEq(t, string(body), string(again))
		}
	})
	t.Run("another entry after acceptance", func(t *testing.T) {
		resp, body := postEntry(t, h, issuanceFQDN, "events", "", []byte(`{}`))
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

		resp, body := postEntry(t, h, issuanceFQDN, "events", "", []byte("entry"))
		refused(t, resp, body, http.StatusBadRequest, "bad_request")
		resp, body = postEntry(t, h, issuanceFQDN, "events", "", nil)
		refused(t, resp, body, http.StatusBadRequest, "bad_request")
		resp, body = postEntry(t, h, issuanceFQDN, "events", "", []byte(`{"pad":"`+strings.Repeat("x", maxEntryBytes)+`"}`))
		refused(t, resp, body, http.StatusBadRequest, "bad_request")
		resp, body = postEntry(t, h, "nobody.agents.example.test", "events", "", entry)
		refused(t, resp, body, http.StatusNotFound, "not_found")
		resp, body = postEntry(t, h, issuanceFQDN, "events", "", []byte(`{}`))
		refused(t, resp, body, http.StatusUnprocessableEntity, "invalid_entry")
		resp, body = postEntry(t, h, issuanceFQDN, "events", "", prepared)
		refused(t, resp, body, http.StatusUnprocessableEntity, "signature_invalid")

		var envelope map[string]any
		require.NoError(t, json.Unmarshal(entry, &envelope))
		envelope["ts"] = int64(envelope["ts"].(float64)) - 1
		tampered, err := json.Marshal(envelope)
		require.NoError(t, err)
		resp, body = postEntry(t, h, issuanceFQDN, "events", "", tampered)
		refused(t, resp, body, http.StatusUnprocessableEntity, "signature_invalid")

		resp, body = postEntry(t, h, issuanceFQDN, "events", "", otherEntity(t, entry))
		refused(t, resp, body, http.StatusUnprocessableEntity, "preparation_mismatch")

		require.NoError(t, json.Unmarshal(entry, &envelope))
		envelope["type"] = string(dnsidlog.LogEventKeyRotation)
		rotation, err := json.Marshal(envelope)
		require.NoError(t, err)
		resp, body = postEntry(t, h, issuanceFQDN, "events", "", rotation)
		refused(t, resp, body, http.StatusUnprocessableEntity, "invalid_entry")

		agent, err := store.GetAgent(context.Background(), issuanceFQDN)
		require.NoError(t, err)
		assert.Equal(t, dnsidlog.AgentStateProvisioning, agent.State, "nothing moved")
		assert.Nil(t, agent.Head)

		putInState(t, r, store, issuanceFQDN, dnsidlog.AgentStateRevoked)
		resp, body = postEntry(t, h, issuanceFQDN, "events", "", entry)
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
				resp, _ := postEntry(t, h, issuanceFQDN, "events", "", entry)
				first <- resp.StatusCode
			}()
			<-j.started
			busy := submitRefused(t, h, entry)
			close(j.release)
			require.Equal(t, http.StatusAccepted, <-first)

			runRegistry(t, r)
			<-l.started
			resp, body := postEntry(t, h, issuanceFQDN, "events", "", entry)
			assert.Equalf(t, http.StatusAccepted, resp.StatusCode, "the same bytes during the append; body: %s", body)
			close(l.release)
			waitAccepted(t, h)
			resp, body = postEntry(t, h, issuanceFQDN, "events", "", entry)
			assert.Equalf(t, http.StatusOK, resp.StatusCode, "body: %s", body)
			return busy
		}

		busy := run(t, ErrorCodes{})
		assert.Equal(t, http.StatusConflict, busy.StatusCode)
		assert.Equal(t, "submission_busy", busy.Code, "bytes not yet journaled while the agent is held")

		t.Run("legacy", func(t *testing.T) {
			assertRetrySame(t, run(t, legacyCodes(t)), http.StatusConflict, "TLOG_SUBMISSION_BUSY", dnsid.SubmissionStatePending)
		})
	})

	t.Run("events while the log does not answer", func(t *testing.T) {
		l := &flakyLog{Log: openTLog(t), appendErr: assert.AnError}
		h, _, store := issuanceServer(t, l)
		resp, prepared := getPrepared(t, h, issuanceFQDN)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		entry := countersign(t, entryLR(t, prepared), prepared)
		resp, body := postEntry(t, h, issuanceFQDN, "events", "", entry)
		assert.Equalf(t, http.StatusAccepted, resp.StatusCode, "acceptance does not wait on the remote log: %s", body)
		agent, err := store.GetAgent(context.Background(), issuanceFQDN)
		require.NoError(t, err)
		assert.Nil(t, agent.Head, "accepted, but not included yet")
	})

	t.Run("a principal is required", func(t *testing.T) {
		h := New(Deps{Registry: issuanceRegistryOnly(t)})
		resp, _ := getPrepared(t, h, issuanceFQDN)
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
		resp, _ = postEntry(t, h, issuanceFQDN, "events", "", []byte(`{}`))
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	})

	t.Run("without a registry", func(t *testing.T) {
		h := New(Deps{Authenticator: anonymous})
		resp, _ := getPrepared(t, h, issuanceFQDN)
		assert.Equal(t, http.StatusInternalServerError, resp.StatusCode)
		resp, _ = postEntry(t, h, issuanceFQDN, "events", "", []byte(`{}`))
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

	resp, _ = postEntry(t, h, issuanceFQDN, "events", "", []byte(`{}`))
	require.Equal(t, http.StatusUnprocessableEntity, resp.StatusCode)
	assert.Empty(t, logs.String(), "a 4xx logs nothing")

	resp, _ = postEntry(t, h, issuanceFQDN, "events", "", entry)
	require.Equal(t, http.StatusAccepted, resp.StatusCode)
	left, err := r.ResumePending(context.Background())
	require.NoError(t, err)
	require.Empty(t, left)

	l.findErr = assert.AnError
	resp, body := postEntry(t, h, issuanceFQDN, "events", "", entry)
	require.Equalf(t, http.StatusServiceUnavailable, resp.StatusCode, "body: %s", body)
	assert.Equal(t, "tlog_unavailable", errorBody(t, body).Error)
	line := logs.String()
	assert.True(t, strings.HasPrefix(line, `level=ERROR msg="request failed" method=POST path=/api/v1/agent/`+issuanceFQDN+`/tlog/events status=503 error=`), line)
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

func TestStatusReportsFailedLogSubmission(t *testing.T) {
	l := &heldLog{
		Log: openTLog(t), started: make(chan struct{}, 2), release: make(chan struct{}),
		err: &remote.HTTPError{Status: 409, Outcome: "rejected", Code: "stale_predecessor", Message: "private backend details"},
	}
	close(l.release)
	h, r, _ := issuanceServer(t, l)
	prepared, lr := prepare(t, h)
	entry := countersign(t, lr, prepared)
	resp, _ := postEntry(t, h, issuanceFQDN, "events", "", entry)
	require.Equal(t, http.StatusAccepted, resp.StatusCode)
	detail, _ := decodeDetail(t, getStatus(t, h, issuanceFQDN))
	assert.Nil(t, detail.Error, "not yet attempted")

	left, err := r.ResumePending(context.Background())
	require.NoError(t, err)
	require.Len(t, left, 1)
	assert.Equal(t, entry, left[0].Entry)
	assert.Contains(t, left[0].LastError, "stale_predecessor")
	detail, raw := decodeDetail(t, getStatus(t, h, issuanceFQDN))
	require.NotNil(t, detail.Error)
	assert.Equal(t, "tlog_unavailable", detail.Error.Code)
	assert.Equal(t, generated.AgentDetailChainRecordStatusIssuancePending, *detail.ChainRecordStatus)
	assert.NotContains(t, fmt.Sprint(raw), "private backend details")

	l.err = nil
	left, err = r.ResumePending(context.Background())
	require.NoError(t, err)
	assert.Empty(t, left)
	detail, _ = decodeDetail(t, getStatus(t, h, issuanceFQDN))
	assert.Nil(t, detail.Error, "cleared when recovery finishes")
	assert.NotNil(t, detail.ChainHead)
}

// submitRefused submits entry to the events route and returns the
// refusal as sdkError reads it.
func submitRefused(t *testing.T, h http.Handler, entry []byte) *dnsid.RegistryAPIError {
	t.Helper()
	resp, body := postEntry(t, h, issuanceFQDN, "events", "", entry)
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
// event ID, the agent is still READY with the new key, and the same bytes
// answer 200 naming it as key_id; the ISSUANCE sent again is then 409.
func TestSubmitKeyRotationRoute(t *testing.T) {
	h, r, _ := issuanceServer(t, openTLog(t))
	issuance := activateAgent(t, h, r)
	entry := signedRotation(t, h, "ed25519-a-private", "ed25519-c-private", nil)

	resp, body := postEntry(t, h, issuanceFQDN, "events", "", entry)
	require.Equalf(t, http.StatusAccepted, resp.StatusCode, "body: %s", body)
	var result generated.SubmissionResult
	require.NoError(t, json.Unmarshal(body, &result))
	assert.Equal(t, generated.SubmissionStateSubmitting, result.State)
	require.Eventually(t, func() bool {
		head := agentStatus(t, h).ChainHead
		return head != nil && head.Type == generated.LogEventTypeKEYROTATION
	}, 5*time.Second, 10*time.Millisecond)
	detail := agentStatus(t, h)
	assert.Equal(t, eventID(t, entryLR(t, entry), entry), detail.ChainHead.EventId)
	assert.Equal(t, "active", record(detail))
	assert.Equal(t, generated.RegistryStatusREADY, detail.Status)
	agent, err := r.Get(context.Background(), issuanceFQDN)
	require.NoError(t, err)
	assert.Equal(t, testkeys.Thumbprint(t, "ed25519-c"), agent.OperationalKey.KID(), "the new key, whose kid is its thumbprint")

	resp, body = postEntry(t, h, issuanceFQDN, "events", "", entry)
	require.Equalf(t, http.StatusOK, resp.StatusCode, "body: %s", body)
	var accepted dnsid.SubmissionResult
	require.NoError(t, json.Unmarshal(body, &accepted), "dnsid-go reads the result")
	assert.Equal(t, dnsid.SubmissionStateAccepted, accepted.State)
	assert.Equal(t, agent.OperationalKey.KID(), accepted.KeyID, "the new key's kid")

	resp, body = postEntry(t, h, issuanceFQDN, "events", "", issuance)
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
			_, _, err := r.Revoke(context.Background(), issuanceFQDN, "keyCompromise")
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
			resp, body := postEntry(t, h, fqdn, "events", "", entry)
			require.Equalf(t, c.status, resp.StatusCode, "body: %s", body)
			got := errorBody(t, body)
			assert.Equal(t, c.code, got.Error)
			assert.Contains(t, got.Message, c.contains)
		})
	}
}
