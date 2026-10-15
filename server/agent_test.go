package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dnsid-ai/server/registry"
)

const testZone = "agents.example.test"

// testAgentKey returns a fresh Ed25519 key and its public JWK as the request
// carries it.
func testAgentKey(t *testing.T) (ed25519.PrivateKey, JWK) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv, JWK{"kty": "OKP", "crv": "Ed25519", "x": base64.RawURLEncoding.EncodeToString(pub), "alg": "EdDSA", "kid": "k1"}
}

// newTestServer builds a handler on a fresh memory store with the test
// zone and anonymous auth, the way the local profile runs.
func newTestServer(t *testing.T, deps Deps) (http.Handler, *registry.MemoryStore) {
	t.Helper()
	store := &registry.MemoryStore{}
	deps.Store = store
	if deps.Authenticator == nil {
		deps.Authenticator = Anonymous{}
	}
	if deps.Zone == "" {
		deps.Zone = testZone
	}
	return New(deps), store
}

// do sends a JSON request and returns the recorder.
func do(t *testing.T, h http.Handler, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var reader *bytes.Reader
	switch b := body.(type) {
	case nil:
		reader = bytes.NewReader(nil)
	case string:
		reader = bytes.NewReader([]byte(b))
	default:
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(data)
	}
	req := httptest.NewRequest(method, path, reader)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// decodeError reads the error shape out of a response.
func decodeError(t *testing.T, rec *httptest.ResponseRecorder) ErrorResponse {
	t.Helper()
	var body ErrorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decoding error body %q: %v", rec.Body.String(), err)
	}
	if body.Error == "" || body.Message == "" {
		t.Fatalf("error body %+v lacks a code or a message", body)
	}
	return body
}

func TestCreateAgent(t *testing.T) {
	_, key := testAgentKey(t)
	tests := []struct {
		name       string
		deps       Deps
		body       any
		wantCode   int
		wantErr    string
		wantDomain string
	}{
		{"assigned name", Deps{}, CreateAgentRequest{Managed: true, PublicKey: key}, http.StatusCreated, "", ""},
		{"caller name", Deps{}, CreateAgentRequest{Managed: true, Name: "alice", PublicKey: key}, http.StatusCreated, "", "alice." + testZone},
		{"caller domain", Deps{}, CreateAgentRequest{Managed: true, Domain: "bob." + testZone, PublicKey: key}, http.StatusCreated, "", "bob." + testZone},
		{"root domain is the zone", Deps{}, CreateAgentRequest{Managed: true, Name: "carol", RootDomain: testZone, PublicKey: key}, http.StatusCreated, "", "carol." + testZone},
		{"governance domain is the entity", Deps{Entity: "example.test"}, CreateAgentRequest{Managed: true, Name: "dave", GovernanceDomain: "example.test", PublicKey: key}, http.StatusCreated, "", "dave." + testZone},
		{"sdk extras are ignored", Deps{}, map[string]any{"managed": true, "name": "erin", "public_key": key, "environment": "production", "tier": "standard", "metadata": map[string]any{"a": 1}}, http.StatusCreated, "", "erin." + testZone},
		{"managed false", Deps{}, CreateAgentRequest{Managed: false, Name: "alice", PublicKey: key}, http.StatusForbidden, codeSelfManagedDisabled, ""},
		{"managed absent", Deps{}, map[string]any{"name": "alice", "public_key": key}, http.StatusForbidden, codeSelfManagedDisabled, ""},
		{"no public key", Deps{}, CreateAgentRequest{Managed: true, Name: "alice"}, http.StatusBadRequest, codeInvalidRequest, ""},
		{"private key", Deps{}, CreateAgentRequest{Managed: true, Name: "alice", PublicKey: JWK{"kty": "OKP", "crv": "Ed25519", "x": key["x"], "d": key["x"]}}, http.StatusBadRequest, codeInvalidPublicKey, ""},
		{"rsa key", Deps{}, CreateAgentRequest{Managed: true, Name: "alice", PublicKey: JWK{"kty": "RSA", "n": "AQAB", "e": "AQAB"}}, http.StatusBadRequest, codeInvalidPublicKey, ""},
		{"domain outside the zone", Deps{}, CreateAgentRequest{Managed: true, Domain: "alice.other.test", PublicKey: key}, http.StatusBadRequest, codeInvalidName, ""},
		{"bad name", Deps{}, CreateAgentRequest{Managed: true, Name: "al ice", PublicKey: key}, http.StatusBadRequest, codeInvalidName, ""},
		{"root domain is not the zone", Deps{}, CreateAgentRequest{Managed: true, Name: "alice", RootDomain: "other.test", PublicKey: key}, http.StatusBadRequest, codeInvalidName, ""},
		{"governance domain is not the entity", Deps{}, CreateAgentRequest{Managed: true, Name: "alice", GovernanceDomain: "other.test", PublicKey: key}, http.StatusBadRequest, codeInvalidRequest, ""},
		{"empty body", Deps{}, nil, http.StatusBadRequest, codeInvalidRequest, ""},
		{"not json", Deps{}, "{", http.StatusBadRequest, codeInvalidRequest, ""},
		{"no zone", Deps{Zone: " "}, CreateAgentRequest{Managed: true, Name: "alice", PublicKey: key}, http.StatusServiceUnavailable, codeZoneNotConfigured, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			deps := tt.deps
			if deps.Zone == " " {
				deps.Zone = ""
				deps.Store = &registry.MemoryStore{}
				deps.Authenticator = Anonymous{}
			}
			var h http.Handler
			var store *registry.MemoryStore
			if deps.Zone == "" && tt.deps.Zone == " " {
				h = New(deps)
			} else {
				h, store = newTestServer(t, deps)
			}
			rec := do(t, h, http.MethodPost, "/api/v1/agent", tt.body)
			if rec.Code != tt.wantCode {
				t.Fatalf("status = %d, want %d; body %s", rec.Code, tt.wantCode, rec.Body.String())
			}
			if tt.wantErr != "" {
				if got := decodeError(t, rec); got.Error != tt.wantErr {
					t.Fatalf("error = %q, want %q (%s)", got.Error, tt.wantErr, got.Message)
				}
				if store != nil {
					if list, _ := store.ListAgents(t.Context(), "", 0); len(list) != 0 {
						t.Fatalf("a refused registration stored %d agents", len(list))
					}
				}
				return
			}
			if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
				t.Fatalf("Content-Type = %q", ct)
			}
			var created AgentCreated
			if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
				t.Fatalf("decoding %s: %v", rec.Body.String(), err)
			}
			if tt.wantDomain != "" && created.Domain != tt.wantDomain {
				t.Fatalf("domain = %q, want %q", created.Domain, tt.wantDomain)
			}
			if !strings.HasSuffix(created.Domain, "."+testZone) || created.ID != created.Domain || created.DomainDisplay != created.Domain {
				t.Fatalf("created = %+v", created)
			}
			if created.Name+"."+testZone != created.Domain {
				t.Fatalf("name = %q, want the label of %q", created.Name, created.Domain)
			}
			if created.Status != statusVerification {
				t.Fatalf("status = %q, want %q", created.Status, statusVerification)
			}
			wantStatusURL := "http://example.com/api/v1/agent/" + created.Domain + "/status"
			wantSU := "https://" + testZone + "/status/" + created.Domain
			if created.StatusURL != wantStatusURL || created.PublicationConfig.StatusURL != wantSU {
				t.Fatalf("status_url = %q / %q, want %q and the su document %q", created.StatusURL, created.PublicationConfig.StatusURL, wantStatusURL, wantSU)
			}
			wantEntity := tt.deps.Entity
			if wantEntity == "" {
				wantEntity = testZone
			}
			if created.PublicationConfig.GovernanceID != wantEntity || created.PublicationConfig.PublishProfile != publishProfile {
				t.Fatalf("publication_config = %+v", created.PublicationConfig)
			}
			if created.OIDCIssuerURL != "http://example.com" {
				t.Fatalf("oidc_issuer_url = %q", created.OIDCIssuerURL)
			}

			agent, err := store.Agent(t.Context(), created.Domain)
			if err != nil {
				t.Fatalf("stored agent: %v", err)
			}
			if agent.State != registry.StateProvisioning {
				t.Fatalf("stored state = %s, want PROVISIONING", agent.State)
			}
			if _, err := store.Challenge(t.Context(), created.Domain); err != nil {
				t.Fatalf("stored challenge: %v", err)
			}
		})
	}
}

func TestCreateAgentDuplicate(t *testing.T) {
	_, key := testAgentKey(t)
	h, _ := newTestServer(t, Deps{})
	if rec := do(t, h, http.MethodPost, "/api/v1/agent", CreateAgentRequest{Managed: true, Name: "alice", PublicKey: key}); rec.Code != http.StatusCreated {
		t.Fatalf("first create = %d: %s", rec.Code, rec.Body.String())
	}
	rec := do(t, h, http.MethodPost, "/api/v1/agent", CreateAgentRequest{Managed: true, Name: "alice", PublicKey: key})
	if rec.Code != http.StatusConflict {
		t.Fatalf("second create = %d, want 409: %s", rec.Code, rec.Body.String())
	}
	if got := decodeError(t, rec); got.Error != codeAgentExists {
		t.Fatalf("error = %q, want %q", got.Error, codeAgentExists)
	}
}

func TestCreateAgentUsesBaseURL(t *testing.T) {
	_, key := testAgentKey(t)
	h, _ := newTestServer(t, Deps{BaseURL: "https://registry.example"})
	rec := do(t, h, http.MethodPost, "/api/v1/agent", CreateAgentRequest{Managed: true, Name: "alice", PublicKey: key})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d: %s", rec.Code, rec.Body.String())
	}
	var created AgentCreated
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	want := "https://registry.example/api/v1/agent/alice." + testZone + "/status"
	if created.StatusURL != want {
		t.Fatalf("status_url = %q, want %q", created.StatusURL, want)
	}
}

func TestStatusName(t *testing.T) {
	tests := []struct {
		state registry.State
		want  string
	}{
		{registry.StatePending, "PENDING"},
		{registry.StateProvisioning, "VERIFICATION"},
		{registry.StateVerifying, "VERIFYING"},
		{registry.StateActive, "READY"},
		{registry.StateRetired, "RETIRED"},
		{registry.StateRevoked, "REVOKED"},
	}
	for _, tt := range tests {
		if got := statusName(tt.state); got != tt.want {
			t.Errorf("statusName(%s) = %q, want %q", tt.state, got, tt.want)
		}
	}
}

// register creates an agent through the handler and returns its detail
// from the status route.
func register(t *testing.T, h http.Handler, name string, key JWK) AgentCreated {
	t.Helper()
	rec := do(t, h, http.MethodPost, "/api/v1/agent", CreateAgentRequest{Managed: true, Name: name, PublicKey: key})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d: %s", rec.Code, rec.Body.String())
	}
	var created AgentCreated
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	return created
}

func TestGetAgentStatus(t *testing.T) {
	_, key := testAgentKey(t)
	h, store := newTestServer(t, Deps{})
	created := register(t, h, "alice", key)

	t.Run("provisioning", func(t *testing.T) {
		rec := do(t, h, http.MethodGet, "/api/v1/agent/"+created.Domain+"/status", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
		}
		var detail AgentDetail
		if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil {
			t.Fatal(err)
		}
		challenge, err := store.Challenge(t.Context(), created.Domain)
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case detail.ID != created.Domain || detail.Domain != created.Domain || detail.DomainDisplay != created.Domain || detail.Name != "alice":
			t.Fatalf("identity fields = %+v", detail)
		case detail.Status != statusVerification || detail.ProtocolStatus.State != PROVISIONING:
			t.Fatalf("status = %q / %q", detail.Status, detail.ProtocolStatus.State)
		case detail.Managed != Dnsid || detail.Environment != defaultEnvironment || !detail.DNSPublished:
			t.Fatalf("managed = %q environment = %q dns_published = %v", detail.Managed, detail.Environment, detail.DNSPublished)
		case detail.Challenge != challenge.Nonce || !detail.ChallengeExpiresAt.Equal(challenge.ExpiresAt):
			t.Fatalf("challenge = %q at %v, want %q at %v", detail.Challenge, detail.ChallengeExpiresAt, challenge.Nonce, challenge.ExpiresAt)
		case detail.ProtocolStatus.LastTransitionAt.IsZero() || detail.CreatedAt.IsZero() || detail.UpdatedAt.IsZero():
			t.Fatalf("timestamps missing: %+v", detail)
		case detail.StatusURL != created.StatusURL || detail.PublicationConfig != created.PublicationConfig:
			t.Fatalf("status_url / publication_config differ from the create response: %+v", detail)
		case detail.RevocationReason != "" || detail.ProtocolStatus.RevocationReason != "":
			t.Fatalf("revocation reason set on a live agent: %+v", detail)
		}
		// The raw document must not carry the optional fields the server lacks.
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
			t.Fatal(err)
		}
		for _, absent := range []string{"revoked_at", "revocation_reason", "error", "dns_published_at", "identity_record_expiring"} {
			if _, ok := raw[absent]; ok {
				t.Errorf("%s is present on a provisioning agent", absent)
			}
		}
	})

	t.Run("name is normalised", func(t *testing.T) {
		rec := do(t, h, http.MethodGet, "/api/v1/agent/ALICE."+testZone+"./status", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("active agent has no challenge", func(t *testing.T) {
		agent, err := store.Agent(t.Context(), created.Domain)
		if err != nil {
			t.Fatal(err)
		}
		now := agent.LastTransitionAt.Add(time.Second)
		if err := agent.Transition(registry.StateVerifying, now); err != nil {
			t.Fatal(err)
		}
		if err := agent.Transition(registry.StateActive, now); err != nil {
			t.Fatal(err)
		}
		if err := store.UpdateAgent(t.Context(), agent); err != nil {
			t.Fatal(err)
		}
		rec := do(t, h, http.MethodGet, "/api/v1/agent/"+created.Domain+"/status", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
		}
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
			t.Fatal(err)
		}
		if _, ok := raw["challenge"]; ok {
			t.Error("challenge present on an active agent")
		}
		if _, ok := raw["challenge_expires_at"]; ok {
			t.Error("challenge_expires_at present on an active agent")
		}
		var detail AgentDetail
		if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil {
			t.Fatal(err)
		}
		if detail.Status != statusReady || detail.ProtocolStatus.State != ACTIVE || !detail.ProtocolStatus.LastTransitionAt.Equal(now) {
			t.Fatalf("status = %q / %q at %v", detail.Status, detail.ProtocolStatus.State, detail.ProtocolStatus.LastTransitionAt)
		}
	})

	t.Run("revoked agent carries the reason", func(t *testing.T) {
		agent, err := store.Agent(t.Context(), created.Domain)
		if err != nil {
			t.Fatal(err)
		}
		if err := agent.Revoke(registry.ReasonKeyCompromise, agent.LastTransitionAt.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if err := store.UpdateAgent(t.Context(), agent); err != nil {
			t.Fatal(err)
		}
		rec := do(t, h, http.MethodGet, "/api/v1/agent/"+created.Domain+"/status", nil)
		var detail AgentDetail
		if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil {
			t.Fatal(err)
		}
		if detail.Status != "REVOKED" || detail.ProtocolStatus.State != REVOKED || detail.ProtocolStatus.RevocationReason != "keyCompromise" || detail.RevocationReason != "keyCompromise" {
			t.Fatalf("revoked detail = %+v", detail)
		}
	})

	t.Run("unknown agent", func(t *testing.T) {
		for _, path := range []string{"/api/v1/agent/nobody." + testZone + "/status", "/api/v1/agent/not%20a%20name/status"} {
			rec := do(t, h, http.MethodGet, path, nil)
			if rec.Code != http.StatusNotFound {
				t.Fatalf("GET %s = %d, want 404: %s", path, rec.Code, rec.Body.String())
			}
			if got := decodeError(t, rec); got.Error != codeAgentNotFound {
				t.Fatalf("error = %q, want %q", got.Error, codeAgentNotFound)
			}
		}
	})
}

// answer is a challenge request for the agent's outstanding nonce, signed
// with priv.
func answer(t *testing.T, store *registry.MemoryStore, domain string, priv ed25519.PrivateKey) ChallengeRequest {
	t.Helper()
	challenge, err := store.Challenge(t.Context(), domain)
	if err != nil {
		t.Fatal(err)
	}
	return ChallengeRequest{Nonce: challenge.Nonce, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(challenge.Nonce)))}
}

func TestSubmitChallenge(t *testing.T) {
	priv, key := testAgentKey(t)
	otherPriv, _ := testAgentKey(t)
	tests := []struct {
		name     string
		path     string // "" means the registered agent's route
		body     func(t *testing.T, store *registry.MemoryStore, domain string) any
		before   func(t *testing.T, store *registry.MemoryStore, domain string)
		wantCode int
		wantErr  string
	}{
		{"right answer", "", func(t *testing.T, s *registry.MemoryStore, d string) any { return answer(t, s, d, priv) }, nil, http.StatusAccepted, ""},
		{"padded signature", "", func(t *testing.T, s *registry.MemoryStore, d string) any {
			a := answer(t, s, d, priv)
			a.Signature = base64.URLEncoding.EncodeToString(ed25519.Sign(priv, []byte(a.Nonce)))
			return a
		}, nil, http.StatusAccepted, ""},
		{"nonce withheld", "", func(t *testing.T, s *registry.MemoryStore, d string) any {
			a := answer(t, s, d, priv)
			a.Nonce = ""
			return a
		}, nil, http.StatusBadRequest, codeInvalidRequest},
		{"signature withheld", "", func(t *testing.T, s *registry.MemoryStore, d string) any {
			a := answer(t, s, d, priv)
			a.Signature = ""
			return a
		}, nil, http.StatusBadRequest, codeInvalidRequest},
		{"signature not base64url", "", func(t *testing.T, s *registry.MemoryStore, d string) any {
			a := answer(t, s, d, priv)
			a.Signature = "not base64!"
			return a
		}, nil, http.StatusBadRequest, codeInvalidRequest},
		{"empty body", "", func(*testing.T, *registry.MemoryStore, string) any { return nil }, nil, http.StatusBadRequest, codeInvalidRequest},
		{"wrong nonce", "", func(t *testing.T, s *registry.MemoryStore, d string) any {
			a := answer(t, s, d, priv)
			a.Nonce = "someone-elses"
			return a
		}, nil, http.StatusBadRequest, codeChallengeMismatch},
		{"wrong key", "", func(t *testing.T, s *registry.MemoryStore, d string) any { return answer(t, s, d, otherPriv) }, nil, http.StatusBadRequest, codeSignatureInvalid},
		{"expired", "", func(t *testing.T, s *registry.MemoryStore, d string) any { return answer(t, s, d, priv) },
			func(t *testing.T, s *registry.MemoryStore, d string) {
				c, err := s.Challenge(t.Context(), d)
				if err != nil {
					t.Fatal(err)
				}
				c.ExpiresAt = time.Now().Add(-time.Minute)
				if err := s.PutChallenge(t.Context(), c); err != nil {
					t.Fatal(err)
				}
			}, http.StatusBadRequest, codeChallengeExpired},
		{"unknown agent", "/api/v1/agent/nobody." + testZone + "/challenge", func(*testing.T, *registry.MemoryStore, string) any {
			return ChallengeRequest{Nonce: "x", Signature: "eA"}
		}, nil, http.StatusNotFound, codeAgentNotFound},
		{"replay", "", func(t *testing.T, s *registry.MemoryStore, d string) any { return answer(t, s, d, priv) },
			func(t *testing.T, s *registry.MemoryStore, d string) {
				// Answer once through the registry so the agent is ACTIVE and
				// the challenge consumed; the request then replays the same
				// nonce and signature.
				c, err := s.Challenge(t.Context(), d)
				if err != nil {
					t.Fatal(err)
				}
				r := &registry.Registry{Store: s, Zone: testZone}
				if _, err := r.AnswerChallenge(t.Context(), d, c.Nonce, ed25519.Sign(priv, []byte(c.Nonce))); err != nil {
					t.Fatal(err)
				}
				if err := s.PutChallenge(t.Context(), c); err != nil { // so answer() can build the request
					t.Fatal(err)
				}
			}, http.StatusConflict, codeAgentNotProvisioning},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, store := newTestServer(t, Deps{})
			created := register(t, h, "alice", key)
			if tt.before != nil {
				tt.before(t, store, created.Domain)
			}
			path := tt.path
			if path == "" {
				path = "/api/v1/agent/" + created.Domain + "/challenge"
			}
			rec := do(t, h, http.MethodPost, path, tt.body(t, store, created.Domain))
			if rec.Code != tt.wantCode {
				t.Fatalf("status = %d, want %d; body %s", rec.Code, tt.wantCode, rec.Body.String())
			}
			agent, err := store.Agent(t.Context(), created.Domain)
			if err != nil {
				t.Fatal(err)
			}
			if tt.wantErr != "" {
				if got := decodeError(t, rec); got.Error != tt.wantErr {
					t.Fatalf("error = %q, want %q (%s)", got.Error, tt.wantErr, got.Message)
				}
				if tt.wantCode != http.StatusConflict && agent.State != registry.StateProvisioning {
					t.Fatalf("state after a refused answer = %s, want PROVISIONING", agent.State)
				}
				return
			}
			if rec.Body.Len() != 0 {
				t.Fatalf("202 with a body: %s", rec.Body.String())
			}
			if agent.State != registry.StateActive {
				t.Fatalf("state after the answer = %s, want ACTIVE", agent.State)
			}
			if _, err := store.Challenge(t.Context(), created.Domain); err == nil {
				t.Fatal("challenge still stored after it was answered")
			}
			rec = do(t, h, http.MethodGet, "/api/v1/agent/"+created.Domain+"/status", nil)
			var detail AgentDetail
			if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil {
				t.Fatal(err)
			}
			if detail.Status != statusReady || detail.ProtocolStatus.State != ACTIVE || detail.Challenge != "" {
				t.Fatalf("detail after the answer = %+v", detail)
			}
		})
	}
}

func TestRejectAgent(t *testing.T) {
	priv, key := testAgentKey(t)
	h, store := newTestServer(t, Deps{})
	created := register(t, h, "alice", key)
	path := "/api/v1/agent/" + created.Domain + "/reject"

	t.Run("provisioning agent", func(t *testing.T) {
		rec := do(t, h, http.MethodPost, path, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("reject = %d: %s", rec.Code, rec.Body.String())
		}
		var resp LifecycleResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		if resp.ID != created.Domain || resp.Status != "REVOKED" || !strings.Contains(resp.StatusNote, "policyViolation") {
			t.Fatalf("lifecycle = %+v", resp)
		}
		agent, err := store.Agent(t.Context(), created.Domain)
		if err != nil {
			t.Fatal(err)
		}
		if agent.State != registry.StateRevoked || agent.RevocationReason != registry.ReasonPolicyViolation {
			t.Fatalf("stored agent = %+v", agent)
		}
		if _, err := store.Challenge(t.Context(), created.Domain); !errors.Is(err, registry.ErrNotFound) {
			t.Fatalf("challenge after reject = %v, want withdrawn", err)
		}
		rec = do(t, h, http.MethodGet, "/api/v1/agent/"+created.Domain+"/status", nil)
		var detail AgentDetail
		if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil {
			t.Fatal(err)
		}
		if detail.Status != "REVOKED" || detail.ProtocolStatus.State != REVOKED || detail.ProtocolStatus.RevocationReason != "policyViolation" || detail.Challenge != "" {
			t.Fatalf("status after reject = %+v", detail)
		}
	})

	t.Run("rejected again", func(t *testing.T) {
		rec := do(t, h, http.MethodPost, path, nil)
		if rec.Code != http.StatusConflict {
			t.Fatalf("second reject = %d, want 409: %s", rec.Code, rec.Body.String())
		}
		if got := decodeError(t, rec); got.Error != codeAgentNotProvisioning {
			t.Fatalf("error = %q, want %q", got.Error, codeAgentNotProvisioning)
		}
	})

	t.Run("active agent", func(t *testing.T) {
		active := register(t, h, "bob", key)
		if rec := do(t, h, http.MethodPost, "/api/v1/agent/"+active.Domain+"/challenge", answer(t, store, active.Domain, priv)); rec.Code != http.StatusAccepted {
			t.Fatalf("challenge = %d: %s", rec.Code, rec.Body.String())
		}
		rec := do(t, h, http.MethodPost, "/api/v1/agent/"+active.Domain+"/reject", nil)
		if rec.Code != http.StatusConflict {
			t.Fatalf("reject of an active agent = %d, want 409: %s", rec.Code, rec.Body.String())
		}
		agent, _ := store.Agent(t.Context(), active.Domain)
		if agent.State != registry.StateActive {
			t.Fatalf("a refused reject changed the state to %s", agent.State)
		}
	})

	t.Run("unknown agent", func(t *testing.T) {
		rec := do(t, h, http.MethodPost, "/api/v1/agent/nobody."+testZone+"/reject", nil)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("reject of an unknown agent = %d, want 404: %s", rec.Code, rec.Body.String())
		}
		if got := decodeError(t, rec); got.Error != codeAgentNotFound {
			t.Fatalf("error = %q, want %q", got.Error, codeAgentNotFound)
		}
	})

	t.Run("member is forbidden", func(t *testing.T) {
		mh := New(Deps{Store: store, Authenticator: fixedRole(RoleMember), Zone: testZone})
		rec := do(t, mh, http.MethodPost, path, nil)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("reject as a member = %d, want 403: %s", rec.Code, rec.Body.String())
		}
	})
}
