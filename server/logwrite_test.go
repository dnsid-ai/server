package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"

	"github.com/dnsid-ai/server/registry"
)

// fakeWriter is a LogWriter that keeps what it is given, indexed in
// order, and fails when told to.
type fakeWriter struct {
	mu      sync.Mutex
	entries [][]byte
	err     error
}

func (f *fakeWriter) Append(_ context.Context, entry []byte) (uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return 0, f.err
	}
	f.entries = append(f.entries, bytes.Clone(entry))
	return uint64(len(f.entries) - 1), nil
}

// sdkAgent plays an agent with dnsid-go's key provider: it registers,
// answers the challenge and countersigns log entries through the SDK.
type sdkAgent struct {
	keys   *dnsid.LocalKeyProvider
	domain string
	logRef string
}

// activateSDKAgent registers the agent through the handlers and answers
// its challenge, the way dnsid-go would, returning it ACTIVE.
func activateSDKAgent(t *testing.T, h http.Handler, name string) *sdkAgent {
	t.Helper()
	a := registerSDKAgent(t, h, name)
	var detail AgentDetail
	decodeJSON(t, do(t, h, http.MethodGet, "/api/v1/agent/"+a.domain+"/status", nil), &detail)
	sig, err := a.keys.Sign([]byte(detail.Challenge))
	if err != nil {
		t.Fatal(err)
	}
	rec := do(t, h, http.MethodPost, "/api/v1/agent/"+a.domain+"/challenge", ChallengeRequest{Nonce: detail.Challenge, Signature: dnsidBase64(sig.Signature)})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("challenge = %d: %s", rec.Code, rec.Body.String())
	}
	return a
}

func registerSDKAgent(t *testing.T, h http.Handler, name string) *sdkAgent {
	t.Helper()
	keys := dnsid.GenerateEd25519KeyProvider()
	raw, err := json.Marshal(keys.JWK())
	if err != nil {
		t.Fatal(err)
	}
	var key JWK
	if err := json.Unmarshal(raw, &key); err != nil {
		t.Fatal(err)
	}
	created := register(t, h, name, key)
	return &sdkAgent{keys: keys, domain: created.Domain, logRef: created.PublicationConfig.LogRef}
}

func dnsidBase64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// tlogRequest sends a tlog-write request with the idempotency key the
// contract requires and a raw body.
func tlogRequest(t *testing.T, h http.Handler, path string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	req.Header.Set("Idempotency-Key", "k-"+t.Name())
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// prepareIssuance asks for the agent's ISSUANCE entry and checks the
// answer's shape: 200, JSON, the lr header naming the agent's stream.
func (a *sdkAgent) prepareIssuance(t *testing.T, h http.Handler) []byte {
	t.Helper()
	rec := tlogRequest(t, h, "/api/v1/agent/"+a.domain+"/tlog/issuance/prepare", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("prepare = %d: %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("prepare Content-Type = %q", ct)
	}
	if lr := rec.Header().Get(logReferenceHeader); lr != a.logRef {
		t.Fatalf("prepare %s = %q, want %q", logReferenceHeader, lr, a.logRef)
	}
	return rec.Body.Bytes()
}

// countersign is the agent's half through dnsid-go.
func (a *sdkAgent) countersign(t *testing.T, prepared []byte) []byte {
	t.Helper()
	client, err := c2sptlog.New(a.logRef)
	if err != nil {
		t.Fatal(err)
	}
	pe, err := client.ParsePreparedEvent(prepared)
	if err != nil {
		t.Fatalf("dnsid-go refuses the prepared entry: %v", err)
	}
	pe, err = client.SignPreparedEvent(t.Context(), pe, c2sptlog.SignerOperationalCountersignature, a.keys)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := client.PreparedEntryBytes(t.Context(), pe)
	if err != nil {
		t.Fatal(err)
	}
	return entry
}

// submit posts the entry and decodes an accepted result.
func (a *sdkAgent) submit(t *testing.T, h http.Handler, entry []byte) SubmissionResult {
	t.Helper()
	rec := tlogRequest(t, h, "/api/v1/agent/"+a.domain+"/tlog/events", entry)
	if rec.Code != http.StatusOK {
		t.Fatalf("submit = %d: %s", rec.Code, rec.Body.String())
	}
	var result SubmissionResult
	decodeJSON(t, rec, &result)
	return result
}

func TestIssuanceEntry(t *testing.T) {
	writer := &fakeWriter{}
	h, store := newTestServer(t, Deps{LogWriter: writer})
	alice := activateSDKAgent(t, h, "alice")
	prepared := alice.prepareIssuance(t, h)
	entry := alice.countersign(t, prepared)

	result := alice.submit(t, h, entry)
	kid, _ := alice.keys.JWK().KeyID()
	switch {
	case result.State != Accepted:
		t.Fatalf("state = %s", result.State)
	case result.EntryHash != registry.EntryHash(entry):
		t.Fatalf("entry_hash = %s", result.EntryHash)
	case result.Index == nil || *result.Index != 0:
		t.Fatalf("index = %v", result.Index)
	case result.KeyID != kid:
		t.Fatalf("key_id = %s, want %s", result.KeyID, kid)
	case result.Lr != alice.logRef+"@0":
		t.Fatalf("lr = %s", result.Lr)
	case len(writer.entries) != 1 || !bytes.Equal(writer.entries[0], entry):
		t.Fatalf("the log holds %d entries", len(writer.entries))
	}
	agent, err := store.Agent(t.Context(), alice.domain)
	if err != nil {
		t.Fatal(err)
	}
	if agent.LogHead.Seq != 1 || agent.LogHead.Index != 0 || !agent.LogHead.Holds(entry) {
		t.Fatalf("LogHead = %+v", agent.LogHead)
	}

	t.Run("same bytes again are accepted at the same index", func(t *testing.T) {
		again := alice.submit(t, h, entry)
		if again.State != Accepted || *again.Index != 0 || again.EntryHash != result.EntryHash || len(writer.entries) != 1 {
			t.Fatalf("resubmission = %+v, log holds %d", again, len(writer.entries))
		}
	})
	t.Run("a second issuance is a conflict", func(t *testing.T) {
		rec := tlogRequest(t, h, "/api/v1/agent/"+alice.domain+"/tlog/issuance/prepare", nil)
		if rec.Code != http.StatusConflict || decodeError(t, rec).Error != codeLogEntryConflict {
			t.Fatalf("prepare again = %d %s", rec.Code, rec.Body.String())
		}
		other := alice.countersign(t, prepared)
		other = []byte(strings.Replace(string(other), `"ts":`, `"ts":1`, 1))
		rec = tlogRequest(t, h, "/api/v1/agent/"+alice.domain+"/tlog/events", other)
		if rec.Code != http.StatusConflict || decodeError(t, rec).Error != codeLogEntryConflict {
			t.Fatalf("submit other bytes = %d %s", rec.Code, rec.Body.String())
		}
	})
	t.Run("the audit history is unchanged", func(t *testing.T) {
		var page EventListResponse
		decodeJSON(t, do(t, h, http.MethodGet, "/api/v1/agent/"+alice.domain+"/events", nil), &page)
		if len(page.Events) != 2 {
			t.Fatalf("events = %+v, want registration and issuance only", page.Events)
		}
	})
}

func TestIssuanceEntryRefused(t *testing.T) {
	writer := &fakeWriter{}
	h, store := newTestServer(t, Deps{LogWriter: writer})
	alice := activateSDKAgent(t, h, "alice")
	entry := alice.countersign(t, alice.prepareIssuance(t, h))
	bob := registerSDKAgent(t, h, "bob")
	carol := activateSDKAgent(t, h, "carol")
	if rec := do(t, h, http.MethodPost, "/api/v1/agent/"+carol.domain+"/revoke", RevokeAgentRequest{Reason: OwnerRequest}); rec.Code != http.StatusOK {
		t.Fatalf("revoke = %d", rec.Code)
	}

	tests := []struct {
		name     string
		path     string
		body     []byte
		wantCode int
		wantErr  string
	}{
		{"prepare for a provisioning agent", "/api/v1/agent/" + bob.domain + "/tlog/issuance/prepare", nil, http.StatusConflict, codeAgentNotActive},
		{"prepare for a revoked agent", "/api/v1/agent/" + carol.domain + "/tlog/issuance/prepare", nil, http.StatusConflict, codeAgentRevoked},
		{"prepare for an unknown agent", "/api/v1/agent/nobody." + testZone + "/tlog/issuance/prepare", nil, http.StatusNotFound, codeAgentNotFound},
		{"submit for a provisioning agent", "/api/v1/agent/" + bob.domain + "/tlog/events", entry, http.StatusConflict, codeAgentNotActive},
		{"submit for an unknown agent", "/api/v1/agent/nobody." + testZone + "/tlog/events", entry, http.StatusNotFound, codeAgentNotFound},
		{"submit an empty body", "/api/v1/agent/" + alice.domain + "/tlog/events", nil, http.StatusBadRequest, codeInvalidRequest},
		{"submit a huge body", "/api/v1/agent/" + alice.domain + "/tlog/events", bytes.Repeat([]byte("x"), maxEntryBytes+1), http.StatusBadRequest, codeInvalidRequest},
		{"submit garbage", "/api/v1/agent/" + alice.domain + "/tlog/events", []byte("{"), http.StatusBadRequest, codeLogEntryInvalid},
		{"submit a retirement", "/api/v1/agent/" + alice.domain + "/tlog/events", []byte(`{"type":"RETIREMENT"}`), http.StatusBadRequest, codeLogEntryInvalid},
		{"submit without the countersignature", "/api/v1/agent/" + alice.domain + "/tlog/events", alice.prepareIssuance(t, h), http.StatusBadRequest, codeSignatureInvalid},
		{"submit with a broken signature", "/api/v1/agent/" + alice.domain + "/tlog/events", []byte(strings.Replace(string(entry), `"sig":"`, `"sig":"AAAA`, 1)), http.StatusBadRequest, codeSignatureInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := tlogRequest(t, h, tt.path, tt.body)
			if rec.Code != tt.wantCode {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tt.wantCode, rec.Body.String())
			}
			if got := decodeError(t, rec); got.Error != tt.wantErr {
				t.Fatalf("code = %s, want %s", got.Error, tt.wantErr)
			}
		})
	}
	if len(writer.entries) != 0 {
		t.Fatalf("the log holds %d entries after refusals", len(writer.entries))
	}

	t.Run("the log fails", func(t *testing.T) {
		writer.err = errors.New("disk full")
		defer func() { writer.err = nil }()
		rec := tlogRequest(t, h, "/api/v1/agent/"+alice.domain+"/tlog/events", entry)
		if rec.Code != http.StatusInternalServerError || decodeError(t, rec).Error != codeInternal {
			t.Fatalf("submit = %d %s", rec.Code, rec.Body.String())
		}
		agent, _ := store.Agent(t.Context(), alice.domain)
		if agent.LogHead.Seq != 0 {
			t.Fatalf("LogHead = %+v after a failed append", agent.LogHead)
		}
	})
	t.Run("no log", func(t *testing.T) {
		h, _ := newTestServer(t, Deps{})
		alice := activateSDKAgent(t, h, "alice")
		for _, path := range []string{"/tlog/issuance/prepare", "/tlog/events"} {
			rec := tlogRequest(t, h, "/api/v1/agent/"+alice.domain+path, entry)
			if rec.Code != http.StatusServiceUnavailable || decodeError(t, rec).Error != codeLogUnavailable {
				t.Fatalf("%s = %d %s", path, rec.Code, rec.Body.String())
			}
		}
	})
}

func TestLifecycleEntries(t *testing.T) {
	writer := &fakeWriter{}
	h, store := newTestServer(t, Deps{LogWriter: writer})
	alice := activateSDKAgent(t, h, "alice")
	alice.submit(t, h, alice.countersign(t, alice.prepareIssuance(t, h)))
	bob := activateSDKAgent(t, h, "bob")
	bob.submit(t, h, bob.countersign(t, bob.prepareIssuance(t, h)))
	carol := activateSDKAgent(t, h, "carol")
	dave := registerSDKAgent(t, h, "dave")

	t.Run("revocation is logged", func(t *testing.T) {
		if rec := do(t, h, http.MethodPost, "/api/v1/agent/"+alice.domain+"/revoke", RevokeAgentRequest{Reason: OwnerRequest}); rec.Code != http.StatusOK {
			t.Fatalf("revoke = %d: %s", rec.Code, rec.Body.String())
		}
		if len(writer.entries) != 3 {
			t.Fatalf("the log holds %d entries, want alice's and bob's ISSUANCE and alice's REVOCATION", len(writer.entries))
		}
		event, err := c2sptlog.LogEventFromEntry(writer.entries[2])
		if err != nil {
			t.Fatalf("dnsid-go refuses the entry: %v", err)
		}
		if event.Type != "REVOCATION" || event.Domain != alice.domain || event.Reason != "cessationOfOperation" || event.InitialEntitySignature == "" {
			t.Fatalf("event = %+v", event)
		}
		agent, _ := store.Agent(t.Context(), alice.domain)
		if agent.LogHead.Seq != 2 || agent.LogHead.Index != 2 || !agent.LogHead.Holds(writer.entries[2]) {
			t.Fatalf("LogHead = %+v", agent.LogHead)
		}
	})
	t.Run("retirement is logged", func(t *testing.T) {
		if rec := do(t, h, http.MethodPost, "/api/v1/agent/"+bob.domain+"/retire", nil); rec.Code != http.StatusOK {
			t.Fatalf("retire = %d: %s", rec.Code, rec.Body.String())
		}
		event, err := c2sptlog.LogEventFromEntry(writer.entries[3])
		if err != nil || event.Type != "RETIREMENT" || event.Domain != bob.domain {
			t.Fatalf("entry 3 = %+v, %v", event, err)
		}
		if rec := do(t, h, http.MethodPost, "/api/v1/agent/"+bob.domain+"/retire", nil); rec.Code != http.StatusOK || len(writer.entries) != 4 {
			t.Fatalf("a second retirement appended: %d entries", len(writer.entries))
		}
	})
	t.Run("nothing without an issuance", func(t *testing.T) {
		if rec := do(t, h, http.MethodPost, "/api/v1/agent/"+carol.domain+"/retire", nil); rec.Code != http.StatusOK {
			t.Fatalf("retire = %d", rec.Code)
		}
		if rec := do(t, h, http.MethodPost, "/api/v1/agent/"+dave.domain+"/cancel", nil); rec.Code != http.StatusOK {
			t.Fatalf("cancel = %d", rec.Code)
		}
		if len(writer.entries) != 4 {
			t.Fatalf("the log holds %d entries after ending agents with no ISSUANCE", len(writer.entries))
		}
	})
	t.Run("the transition stands when the log fails", func(t *testing.T) {
		erin := activateSDKAgent(t, h, "erin")
		erin.submit(t, h, erin.countersign(t, erin.prepareIssuance(t, h)))
		writer.err = errors.New("disk full")
		defer func() { writer.err = nil }()
		if rec := do(t, h, http.MethodPost, "/api/v1/agent/"+erin.domain+"/revoke", RevokeAgentRequest{Reason: KeyCompromise}); rec.Code != http.StatusOK {
			t.Fatalf("revoke = %d", rec.Code)
		}
		agent, _ := store.Agent(t.Context(), erin.domain)
		if agent.State != registry.StateRevoked || agent.LogHead.Seq != 1 {
			t.Fatalf("agent = %s with LogHead %+v", agent.State, agent.LogHead)
		}
	})
	t.Run("no log writer", func(t *testing.T) {
		h, _ := newTestServer(t, Deps{})
		frank := activateSDKAgent(t, h, "frank")
		if rec := do(t, h, http.MethodPost, "/api/v1/agent/"+frank.domain+"/revoke", RevokeAgentRequest{Reason: OwnerRequest}); rec.Code != http.StatusOK {
			t.Fatalf("revoke = %d", rec.Code)
		}
	})
}
