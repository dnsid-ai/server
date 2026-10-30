package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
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

// heldLog is a tessera log whose Append sends on started, waits for
// release and then fails with err when it is set, and whose Size fails
// with sizeErr when it is set.
type heldLog struct {
	*tessera.Log
	started, release         chan struct{}
	sizeStarted, sizeRelease chan struct{}
	err, sizeErr             error
}

func (l *heldLog) Size(ctx context.Context) (uint64, error) {
	if l.sizeErr != nil {
		return 0, l.sizeErr
	}
	if l.sizeStarted != nil {
		l.sizeStarted <- struct{}{}
		<-l.sizeRelease
	}
	return l.Log.Size(ctx)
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
func issuanceServerWith(t *testing.T, l issuanceLog, codes ErrorCodes) (http.Handler, *registry.Registry, *sqlite.Store) {
	t.Helper()
	store, err := sqlite.Open(sqlite.Memory)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	opts := registry.Options{
		Zone: "agents.example.test", Entity: "example.test", ExternalURL: "https://registry.example.test",
		Now: func() time.Time { return t0 }, Rand: strings.NewReader(strings.Repeat("\xab", 1024)),
	}
	if l != nil {
		opts.TransparencyLog = l
	}
	r, err := newWithDefaults(store, opts)
	require.NoError(t, err)
	deps := Deps{Authenticator: Anonymous{}, Registry: r, ErrorCodes: codes}
	if l != nil {
		deps.TransparencyLog = l
	}
	h := New(deps)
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

// prepare asks the prepare route for the agent's entry and returns the
// bytes and the log reference they name, expecting 201.
func prepare(t *testing.T, h http.Handler) ([]byte, string) {
	t.Helper()
	resp, body := postEntry(t, h, issuanceFQDN, "issuance/prepare", "", nil)
	require.Equalf(t, http.StatusCreated, resp.StatusCode, "body: %s", body)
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

// runRegistry runs r's background appends until the test ends.
func runRegistry(t *testing.T, r *registry.Registry) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.Run(ctx, time.Hour, nil)
	}()
	t.Cleanup(func() { cancel(); <-done })
}

// waitAccepted polls the agent's status until its chain_record_status is
// accepted.
func waitAccepted(t *testing.T, h http.Handler) {
	t.Helper()
	require.Eventually(t, func() bool {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/agent/"+issuanceFQDN+"/status", nil)
		req.Host = "registry.example.test"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var detail generated.AgentDetail
		return json.Unmarshal(rec.Body.Bytes(), &detail) == nil && detail.ChainRecordStatus != nil &&
			*detail.ChainRecordStatus == generated.AgentDetailChainRecordStatusAccepted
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

	resp, prepared := postEntry(t, h, issuanceFQDN, "issuance/prepare", "", nil)
	require.Equalf(t, http.StatusCreated, resp.StatusCode, "body: %s", prepared)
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

	t.Run("prepare replays", func(t *testing.T) {
		for _, key := range []string{"", "any key", strings.Repeat("k", 300)} {
			resp, again := postEntry(t, h, issuanceFQDN, "issuance/prepare", key, nil)
			assert.Equalf(t, http.StatusOK, resp.StatusCode, "Idempotency-Key %q is ignored", key)
			assert.Equal(t, prepared, again)
		}
	})

	entry := countersign(t, lr, prepared)
	resp, body := postEntry(t, h, issuanceFQDN, "events", "", entry)
	require.Equalf(t, http.StatusAccepted, resp.StatusCode, "body: %s", body)
	var submitting dnsid.SubmissionResult
	require.NoError(t, json.Unmarshal(body, &submitting), "dnsid-go reads the acknowledgement")
	sum := sha256.Sum256(entry)
	assert.Equal(t, dnsid.SubmissionStateSubmitting, submitting.State)
	assert.Equal(t, hex.EncodeToString(sum[:]), submitting.EntryHash)
	assert.Nil(t, submitting.Index)
	assert.NotContains(t, string(body), `"index"`)
	assert.NotContains(t, string(body), `"lr"`)
	assert.Equal(t, generated.AgentDetailChainRecordStatusSubmitting, *agentStatus(t, h).ChainRecordStatus)

	runRegistry(t, r)
	waitAccepted(t, h)
	resp, body = postEntry(t, h, issuanceFQDN, "events", "", entry)
	require.Equalf(t, http.StatusOK, resp.StatusCode, "body: %s", body)
	var result dnsid.SubmissionResult
	require.NoError(t, json.Unmarshal(body, &result), "dnsid-go reads the result")
	assert.Equal(t, dnsid.SubmissionStateAccepted, result.State)
	assert.Equal(t, hex.EncodeToString(sum[:]), result.EntryHash)
	require.NotNil(t, result.Index)
	assert.Equal(t, uint64(0), *result.Index)
	assert.Equal(t, lr+"@0", result.LogRef)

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
	t.Run("prepare after acceptance replays too", func(t *testing.T) {
		resp, again := postEntry(t, h, issuanceFQDN, "issuance/prepare", "", nil)
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, prepared, again)
	})
	t.Run("the stored agent", func(t *testing.T) {
		agent, err := store.GetAgent(context.Background(), issuanceFQDN)
		require.NoError(t, err)
		assert.Equal(t, dnsidlog.AgentStateActive, agent.State)
		require.NotNil(t, agent.Issuance)
		assert.Equal(t, registry.IssuanceAccepted, agent.Issuance.State)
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
		resp, body := postEntry(t, h, "nobody.agents.example.test", "issuance/prepare", "", nil)
		refused(t, resp, body, http.StatusNotFound, "not_found")
		resp, body = postEntry(t, h, "not%20a%20name", "issuance/prepare", "", nil)
		refused(t, resp, body, http.StatusNotFound, "not_found")

		putInState(t, r, store, issuanceFQDN, dnsidlog.AgentStateRevoked)
		resp, body = postEntry(t, h, issuanceFQDN, "issuance/prepare", "", nil)
		assert.Equalf(t, http.StatusOK, resp.StatusCode, "a replay answers whatever the state; body: %s", body)
		h2, r2, store2 := issuanceServer(t, openTLog(t))
		putInState(t, r2, store2, issuanceFQDN, dnsidlog.AgentStateActive)
		resp, body = postEntry(t, h2, issuanceFQDN, "issuance/prepare", "", nil)
		refused(t, resp, body, http.StatusConflict, "wrong_state")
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
		envelope["ts"] = int64(envelope["ts"].(float64)) + 1
		tampered, err := json.Marshal(envelope)
		require.NoError(t, err)
		resp, body = postEntry(t, h, issuanceFQDN, "events", "", tampered)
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
		assert.Equal(t, registry.IssuancePrepared, agent.Issuance.State)

		putInState(t, r, store, issuanceFQDN, dnsidlog.AgentStateRevoked)
		resp, body = postEntry(t, h, issuanceFQDN, "events", "", entry)
		refused(t, resp, body, http.StatusConflict, "wrong_state")
	})

	t.Run("events under legacy", func(t *testing.T) {
		h, _, _ := issuanceServerWith(t, openTLog(t), legacyCodes(t))
		prepared, lr := prepare(t, h)
		var envelope map[string]any
		require.NoError(t, json.Unmarshal(countersign(t, lr, prepared), &envelope))
		envelope["ts"] = int64(envelope["ts"].(float64)) + 1
		tampered, err := json.Marshal(envelope)
		require.NoError(t, err)
		for body, code := range map[string]string{`{}`: "TLOG_INVALID_ENTRY", string(tampered): "TLOG_PREPARATION_MISMATCH"} {
			e := submitRefused(t, h, []byte(body))
			assert.Equal(t, http.StatusUnprocessableEntity, e.StatusCode)
			assert.Equal(t, code, e.Code)
			assert.False(t, e.RetrySameEntry(), code)
			assert.Equal(t, dnsid.SubmissionStateRejected, e.SubmissionState(), code)
		}
	})

	t.Run("events while the agent is held, during the append, and with the row lost", func(t *testing.T) {
		ctx := context.Background()
		run := func(t *testing.T, codes ErrorCodes) (busy, indeterminate *dnsid.RegistryAPIError) {
			l := &heldLog{Log: openTLog(t), started: make(chan struct{}, 1), release: make(chan struct{})}
			h, r, _ := issuanceServerWith(t, l, codes)
			resp, prepared := postEntry(t, h, issuanceFQDN, "issuance/prepare", "", nil)
			require.Equal(t, http.StatusCreated, resp.StatusCode)
			entry := countersign(t, entryLR(t, prepared), prepared)

			l.sizeStarted, l.sizeRelease = make(chan struct{}, 1), make(chan struct{})
			first := make(chan int)
			go func() {
				resp, _ := postEntry(t, h, issuanceFQDN, "events", "", entry)
				first <- resp.StatusCode
			}()
			<-l.sizeStarted
			busy = submitRefused(t, h, entry)
			close(l.sizeRelease)
			require.Equal(t, http.StatusAccepted, <-first)

			runRegistry(t, r)
			<-l.started
			resp, body := postEntry(t, h, issuanceFQDN, "events", "", entry)
			assert.Equalf(t, http.StatusAccepted, resp.StatusCode, "the same bytes during the append; body: %s", body)
			close(l.release)
			waitAccepted(t, h)
			resp, body = postEntry(t, h, issuanceFQDN, "events", "", entry)
			assert.Equalf(t, http.StatusOK, resp.StatusCode, "body: %s", body)

			h, _, store := issuanceServerWith(t, openTLog(t), codes)
			_, prepared = postEntry(t, h, issuanceFQDN, "issuance/prepare", "", nil)
			entry = countersign(t, entryLR(t, prepared), prepared)
			agent, err := store.GetAgent(ctx, issuanceFQDN)
			require.NoError(t, err)
			sum := sha256.Sum256(entry)
			agent.Issuance.State, agent.Issuance.EntryHash = registry.IssuanceSubmitting, hex.EncodeToString(sum[:])
			require.NoError(t, store.UpdateAgent(ctx, agent))
			return busy, submitRefused(t, h, entry)
		}

		busy, indeterminate := run(t, ErrorCodes{})
		assert.Equal(t, http.StatusConflict, busy.StatusCode)
		assert.Equal(t, "submission_busy", busy.Code, "unmarked bytes while the agent is held")
		assert.Equal(t, http.StatusServiceUnavailable, indeterminate.StatusCode)
		assert.Equal(t, "submission_indeterminate", indeterminate.Code, "a marked entry with no row")

		t.Run("legacy", func(t *testing.T) {
			busy, indeterminate := run(t, legacyCodes(t))
			assertRetrySame(t, busy, http.StatusConflict, "TLOG_SUBMISSION_BUSY", dnsid.SubmissionStatePending)
			assertRetrySame(t, indeterminate, http.StatusServiceUnavailable, "TLOG_SUBMISSION_INDETERMINATE", dnsid.SubmissionStateIndeterminate)
		})
	})

	t.Run("events while the log does not answer", func(t *testing.T) {
		l := &heldLog{Log: openTLog(t), sizeErr: assert.AnError}
		h, _, store := issuanceServer(t, l)
		resp, prepared := postEntry(t, h, issuanceFQDN, "issuance/prepare", "", nil)
		require.Equal(t, http.StatusCreated, resp.StatusCode)
		entry := countersign(t, entryLR(t, prepared), prepared)
		resp, body := postEntry(t, h, issuanceFQDN, "events", "", entry)
		refused(t, resp, body, http.StatusServiceUnavailable, "tlog_unavailable")
		agent, err := store.GetAgent(context.Background(), issuanceFQDN)
		require.NoError(t, err)
		assert.Equal(t, registry.IssuancePrepared, agent.Issuance.State, "nothing was submitted")
	})

	t.Run("events without a preparation", func(t *testing.T) {
		h, _, _ := issuanceServer(t, openTLog(t))
		resp, body := postEntry(t, h, issuanceFQDN, "events", "", []byte(`{}`))
		refused(t, resp, body, http.StatusNotFound, "preparation_not_found")
	})

	t.Run("no log", func(t *testing.T) {
		h, _, _ := issuanceServer(t, nil)
		resp, body := postEntry(t, h, issuanceFQDN, "issuance/prepare", "", nil)
		refused(t, resp, body, http.StatusServiceUnavailable, "tlog_unavailable")
		resp, body = postEntry(t, h, issuanceFQDN, "events", "", []byte(`{}`))
		refused(t, resp, body, http.StatusServiceUnavailable, "tlog_unavailable")
	})

	t.Run("a principal is required", func(t *testing.T) {
		h := New(Deps{Registry: issuanceRegistryOnly(t)})
		resp, _ := postEntry(t, h, issuanceFQDN, "issuance/prepare", "", nil)
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
		resp, _ = postEntry(t, h, issuanceFQDN, "events", "", []byte(`{}`))
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	})

	t.Run("without a registry", func(t *testing.T) {
		h := New(Deps{Authenticator: Anonymous{}})
		resp, _ := postEntry(t, h, issuanceFQDN, "issuance/prepare", "", nil)
		assert.Equal(t, http.StatusInternalServerError, resp.StatusCode)
		resp, _ = postEntry(t, h, issuanceFQDN, "events", "", []byte(`{}`))
		assert.Equal(t, http.StatusInternalServerError, resp.StatusCode)
	})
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
