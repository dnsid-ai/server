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
	started, release chan struct{}
	err, sizeErr     error
}

func (l *heldLog) Size(ctx context.Context) (uint64, error) {
	if l.sizeErr != nil {
		return 0, l.sizeErr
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
	deps := Deps{Authenticator: Anonymous{}, Registry: r}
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
// the events route takes it back countersigned, appends it and moves the
// agent to READY, and each route replays with or without the deprecated
// key.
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
	require.Equalf(t, http.StatusCreated, resp.StatusCode, "body: %s", body)
	var result dnsid.SubmissionResult
	require.NoError(t, json.Unmarshal(body, &result), "dnsid-go reads the result")
	sum := sha256.Sum256(entry)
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
		assert.Equal(t, codePreparationMismatch, errorBody(t, body).Error)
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
		refused(t, resp, body, http.StatusNotFound, codeNotFound)
		resp, body = postEntry(t, h, "not%20a%20name", "issuance/prepare", "", nil)
		refused(t, resp, body, http.StatusNotFound, codeNotFound)

		putInState(t, r, store, issuanceFQDN, dnsidlog.AgentStateRevoked)
		resp, body = postEntry(t, h, issuanceFQDN, "issuance/prepare", "", nil)
		assert.Equalf(t, http.StatusOK, resp.StatusCode, "a replay answers whatever the state; body: %s", body)
		h2, r2, store2 := issuanceServer(t, openTLog(t))
		putInState(t, r2, store2, issuanceFQDN, dnsidlog.AgentStateActive)
		resp, body = postEntry(t, h2, issuanceFQDN, "issuance/prepare", "", nil)
		refused(t, resp, body, http.StatusConflict, codeWrongState)
	})

	t.Run("events", func(t *testing.T) {
		h, r, store, prepared, lr := fresh(t)
		entry := countersign(t, lr, prepared)

		resp, body := postEntry(t, h, issuanceFQDN, "events", "", []byte("entry"))
		refused(t, resp, body, http.StatusBadRequest, codeBadRequest)
		resp, body = postEntry(t, h, issuanceFQDN, "events", "", nil)
		refused(t, resp, body, http.StatusBadRequest, codeBadRequest)
		resp, body = postEntry(t, h, issuanceFQDN, "events", "", []byte(`{"pad":"`+strings.Repeat("x", maxEntryBytes)+`"}`))
		refused(t, resp, body, http.StatusBadRequest, codeBadRequest)
		resp, body = postEntry(t, h, "nobody.agents.example.test", "events", "", entry)
		refused(t, resp, body, http.StatusNotFound, codeNotFound)
		resp, body = postEntry(t, h, issuanceFQDN, "events", "", []byte(`{}`))
		refused(t, resp, body, http.StatusUnprocessableEntity, codeInvalidEntry)
		resp, body = postEntry(t, h, issuanceFQDN, "events", "", prepared)
		refused(t, resp, body, http.StatusUnprocessableEntity, codeSignatureInvalid)

		var envelope map[string]any
		require.NoError(t, json.Unmarshal(entry, &envelope))
		envelope["ts"] = int64(envelope["ts"].(float64)) + 1
		tampered, err := json.Marshal(envelope)
		require.NoError(t, err)
		resp, body = postEntry(t, h, issuanceFQDN, "events", "", tampered)
		refused(t, resp, body, http.StatusUnprocessableEntity, codePreparationMismatch)

		require.NoError(t, json.Unmarshal(entry, &envelope))
		envelope["type"] = string(dnsidlog.LogEventKeyRotation)
		rotation, err := json.Marshal(envelope)
		require.NoError(t, err)
		resp, body = postEntry(t, h, issuanceFQDN, "events", "", rotation)
		refused(t, resp, body, http.StatusUnprocessableEntity, codeInvalidEntry)

		agent, err := store.GetAgent(context.Background(), issuanceFQDN)
		require.NoError(t, err)
		assert.Equal(t, dnsidlog.AgentStateProvisioning, agent.State, "nothing moved")
		assert.Equal(t, registry.IssuancePrepared, agent.Issuance.State)

		putInState(t, r, store, issuanceFQDN, dnsidlog.AgentStateRevoked)
		resp, body = postEntry(t, h, issuanceFQDN, "events", "", entry)
		refused(t, resp, body, http.StatusConflict, codeWrongState)
	})

	t.Run("events while the append runs, and after it fails", func(t *testing.T) {
		l := &heldLog{Log: openTLog(t), started: make(chan struct{}, 2), release: make(chan struct{}), err: assert.AnError}
		h, _, _ := issuanceServer(t, l)
		resp, prepared := postEntry(t, h, issuanceFQDN, "issuance/prepare", "", nil)
		require.Equal(t, http.StatusCreated, resp.StatusCode)
		entry := countersign(t, entryLR(t, prepared), prepared)

		first := make(chan []byte)
		go func() {
			resp, body := postEntry(t, h, issuanceFQDN, "events", "", entry)
			assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
			first <- body
		}()
		<-l.started
		resp, body := postEntry(t, h, issuanceFQDN, "events", "", entry)
		refused(t, resp, body, http.StatusConflict, codeSubmissionBusy)
		close(l.release)
		assert.Equal(t, codeSubmissionIndeterminate, errorBody(t, <-first).Error, "a failed append is indeterminate")

		l.err = nil
		resp, body = postEntry(t, h, issuanceFQDN, "events", "", entry)
		assert.Equalf(t, http.StatusCreated, resp.StatusCode, "the retry appends; body: %s", body)
	})

	t.Run("events while the log does not answer", func(t *testing.T) {
		l := &heldLog{Log: openTLog(t), sizeErr: assert.AnError}
		h, _, store := issuanceServer(t, l)
		resp, prepared := postEntry(t, h, issuanceFQDN, "issuance/prepare", "", nil)
		require.Equal(t, http.StatusCreated, resp.StatusCode)
		entry := countersign(t, entryLR(t, prepared), prepared)
		resp, body := postEntry(t, h, issuanceFQDN, "events", "", entry)
		refused(t, resp, body, http.StatusServiceUnavailable, codeTLogUnavailable)
		agent, err := store.GetAgent(context.Background(), issuanceFQDN)
		require.NoError(t, err)
		assert.Equal(t, registry.IssuancePrepared, agent.Issuance.State, "nothing was submitted")
	})

	t.Run("events without a preparation", func(t *testing.T) {
		h, _, _ := issuanceServer(t, openTLog(t))
		resp, body := postEntry(t, h, issuanceFQDN, "events", "", []byte(`{}`))
		refused(t, resp, body, http.StatusNotFound, codePreparationNotFound)
	})

	t.Run("no log", func(t *testing.T) {
		h, _, _ := issuanceServer(t, nil)
		resp, body := postEntry(t, h, issuanceFQDN, "issuance/prepare", "", nil)
		refused(t, resp, body, http.StatusServiceUnavailable, codeTLogUnavailable)
		resp, body = postEntry(t, h, issuanceFQDN, "events", "", []byte(`{}`))
		refused(t, resp, body, http.StatusServiceUnavailable, codeTLogUnavailable)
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
