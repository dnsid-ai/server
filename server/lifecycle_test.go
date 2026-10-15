package server

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/dnsid-ai/server/registry"
)

// activate registers the agent and answers its challenge through the
// handlers, returning its name.
func activate(t *testing.T, h http.Handler, store *registry.MemoryStore, name string, priv ed25519.PrivateKey, key JWK) string {
	t.Helper()
	created := register(t, h, name, key)
	rec := do(t, h, http.MethodPost, "/api/v1/agent/"+created.Domain+"/challenge", answer(t, store, created.Domain, priv))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("challenge = %d: %s", rec.Code, rec.Body.String())
	}
	return created.Domain
}

func TestListAgentEvents(t *testing.T) {
	priv, key := testAgentKey(t)
	h, store := newTestServer(t, Deps{})
	domain := activate(t, h, store, "alice", priv, key)
	path := "/api/v1/agent/" + domain + "/events"

	t.Run("whole history newest first", func(t *testing.T) {
		var page EventListResponse
		decodeJSON(t, do(t, h, http.MethodGet, path, nil), &page)
		if len(page.Events) != 2 || page.NextCursor != "" {
			t.Fatalf("page = %+v, want two events and no cursor", page)
		}
		issuance, registration := page.Events[0], page.Events[1]
		if issuance.EventType != "ISSUANCE" || issuance.AgentID != domain || issuance.ActorID != domain || issuance.CreatedAt.IsZero() || issuance.ID == "" {
			t.Errorf("newest = %+v", issuance)
		}
		if issuance.Details["from"] != "PROVISIONING" || issuance.Details["to"] != "ACTIVE" {
			t.Errorf("issuance details = %v", issuance.Details)
		}
		if registration.EventType != "REGISTRATION" || registration.ActorID != "anonymous" || registration.Details["from"] != "PENDING" || registration.Details["to"] != "PROVISIONING" {
			t.Errorf("oldest = %+v", registration)
		}
		if _, ok := registration.Details["reason"]; ok {
			t.Errorf("reason present on a registration: %v", registration.Details)
		}
	})

	t.Run("paged", func(t *testing.T) {
		var first EventListResponse
		decodeJSON(t, do(t, h, http.MethodGet, path+"?limit=1", nil), &first)
		if len(first.Events) != 1 || first.Events[0].EventType != "ISSUANCE" || first.NextCursor != first.Events[0].ID {
			t.Fatalf("first page = %+v", first)
		}
		var second EventListResponse
		decodeJSON(t, do(t, h, http.MethodGet, path+"?limit=1&cursor="+first.NextCursor, nil), &second)
		if len(second.Events) != 1 || second.Events[0].EventType != "REGISTRATION" || second.NextCursor != "" {
			t.Fatalf("second page = %+v", second)
		}
		var past EventListResponse
		decodeJSON(t, do(t, h, http.MethodGet, path+"?cursor="+second.Events[0].ID, nil), &past)
		if len(past.Events) != 0 || past.NextCursor != "" {
			t.Fatalf("page past the oldest = %+v", past)
		}
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(do(t, h, http.MethodGet, path+"?cursor="+second.Events[0].ID, nil).Body.Bytes(), &raw); err != nil {
			t.Fatal(err)
		}
		if string(raw["events"]) != "[]" {
			t.Errorf("events on an empty page = %s, want []", raw["events"])
		}
		if _, ok := raw["next_cursor"]; ok {
			t.Error("next_cursor present on the last page")
		}
	})

	t.Run("limit is capped", func(t *testing.T) {
		var page EventListResponse
		decodeJSON(t, do(t, h, http.MethodGet, path+"?limit=100000", nil), &page)
		if len(page.Events) != 2 {
			t.Fatalf("page = %+v", page)
		}
	})

	t.Run("refusals", func(t *testing.T) {
		tests := []struct {
			name     string
			path     string
			wantCode int
			wantErr  string
		}{
			{"limit zero", path + "?limit=0", http.StatusBadRequest, codeInvalidRequest},
			{"limit negative", path + "?limit=-3", http.StatusBadRequest, codeInvalidRequest},
			{"limit not a number", path + "?limit=ten", http.StatusBadRequest, codeInvalidRequest},
			{"cursor not a number", path + "?cursor=abc", http.StatusBadRequest, codeInvalidCursor},
			{"cursor zero", path + "?cursor=0", http.StatusBadRequest, codeInvalidCursor},
			{"unknown agent", "/api/v1/agent/nobody." + testZone + "/events", http.StatusNotFound, codeAgentNotFound},
			{"not a name", "/api/v1/agent/not%20a%20name/events", http.StatusNotFound, codeAgentNotFound},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				rec := do(t, h, http.MethodGet, tt.path, nil)
				if rec.Code != tt.wantCode {
					t.Fatalf("status = %d, want %d: %s", rec.Code, tt.wantCode, rec.Body.String())
				}
				if got := decodeError(t, rec); got.Error != tt.wantErr {
					t.Fatalf("error = %q, want %q", got.Error, tt.wantErr)
				}
			})
		}
	})
}

func TestRevokeAgent(t *testing.T) {
	tests := []struct {
		name       string
		setup      func(t *testing.T, h http.Handler, store *registry.MemoryStore) string // returns the path's fqdn
		body       any
		wantCode   int
		wantErr    string
		wantReason registry.RevocationReason
	}{
		{"owner request", activateAlice, RevokeAgentRequest{AgentID: "alice." + testZone, Reason: OwnerRequest}, http.StatusOK, "", registry.ReasonCessationOfOperation},
		{"key compromise", activateAlice, RevokeAgentRequest{AgentID: "alice." + testZone, Reason: KeyCompromise}, http.StatusOK, "", registry.ReasonKeyCompromise},
		{"no agent_id", activateAlice, map[string]string{"reason": "owner_request"}, http.StatusOK, "", registry.ReasonCessationOfOperation},
		{"provisioning agent", registerAlice, RevokeAgentRequest{Reason: OwnerRequest}, http.StatusOK, "", registry.ReasonCessationOfOperation},
		{"unknown reason", activateAlice, map[string]string{"reason": "because"}, http.StatusBadRequest, codeInvalidRequest, ""},
		{"no reason", activateAlice, map[string]string{"agent_id": "alice." + testZone}, http.StatusBadRequest, codeInvalidRequest, ""},
		{"empty body", activateAlice, nil, http.StatusBadRequest, codeInvalidRequest, ""},
		{"agent_id is another agent", activateAlice, RevokeAgentRequest{AgentID: "bob." + testZone, Reason: OwnerRequest}, http.StatusBadRequest, codeInvalidRequest, ""},
		{"already revoked", func(t *testing.T, h http.Handler, store *registry.MemoryStore) string {
			fqdn := activateAlice(t, h, store)
			if rec := do(t, h, http.MethodPost, "/api/v1/agent/"+fqdn+"/revoke", RevokeAgentRequest{Reason: OwnerRequest}); rec.Code != http.StatusOK {
				t.Fatalf("first revoke = %d: %s", rec.Code, rec.Body.String())
			}
			return fqdn
		}, RevokeAgentRequest{Reason: KeyCompromise}, http.StatusConflict, codeAgentRevoked, ""},
		{"retired", func(t *testing.T, h http.Handler, store *registry.MemoryStore) string {
			fqdn := activateAlice(t, h, store)
			retireInStore(t, store, fqdn)
			return fqdn
		}, RevokeAgentRequest{Reason: KeyCompromise}, http.StatusConflict, codeAgentRetired, ""},
		{"unknown agent", func(*testing.T, http.Handler, *registry.MemoryStore) string { return "nobody." + testZone }, RevokeAgentRequest{Reason: OwnerRequest}, http.StatusNotFound, codeAgentNotFound, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, store := newTestServer(t, Deps{})
			fqdn := tt.setup(t, h, store)
			rec := do(t, h, http.MethodPost, "/api/v1/agent/"+fqdn+"/revoke", tt.body)
			if rec.Code != tt.wantCode {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tt.wantCode, rec.Body.String())
			}
			if tt.wantErr != "" {
				if got := decodeError(t, rec); got.Error != tt.wantErr {
					t.Fatalf("error = %q, want %q (%s)", got.Error, tt.wantErr, got.Message)
				}
				return
			}
			var res LifecycleResponse
			decodeJSON(t, rec, &res)
			if res.ID != fqdn || res.Status != "REVOKED" || res.StatusNote == "" {
				t.Fatalf("response = %+v", res)
			}
			agent, err := store.Agent(t.Context(), fqdn)
			if err != nil {
				t.Fatal(err)
			}
			if agent.State != registry.StateRevoked || agent.RevocationReason != tt.wantReason {
				t.Fatalf("stored = %+v, want REVOKED with %s", agent, tt.wantReason)
			}
			if _, err := store.Challenge(t.Context(), fqdn); err == nil {
				t.Fatal("challenge still stored after revocation")
			}

			var detail AgentDetail
			decodeJSON(t, do(t, h, http.MethodGet, "/api/v1/agent/"+fqdn+"/status", nil), &detail)
			if detail.Status != "REVOKED" || detail.ProtocolStatus.State != REVOKED || detail.ProtocolStatus.RevocationReason != string(tt.wantReason) || detail.RevocationReason != string(tt.wantReason) || !detail.RevokedAt.Equal(agent.LastTransitionAt) || detail.Challenge != "" {
				t.Fatalf("detail = %+v", detail)
			}

			var page EventListResponse
			decodeJSON(t, do(t, h, http.MethodGet, "/api/v1/agent/"+fqdn+"/events?limit=1", nil), &page)
			if len(page.Events) != 1 || page.Events[0].EventType != "REVOCATION" || page.Events[0].Details["reason"] != string(tt.wantReason) || page.Events[0].ActorID != "anonymous" {
				t.Fatalf("newest event = %+v", page.Events)
			}

			rec = getHosted(t, h, http.MethodGet, fqdn, registry.OperationalKeyPath)
			if rec.Code != http.StatusGone || rec.Header().Get("Content-Type") != "application/json" {
				t.Fatalf("JWKS after revocation = %d %s: %s", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
			}
			var tombstone map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &tombstone); err != nil {
				t.Fatal(err)
			}
			if tombstone["status"] != tombstoneRevoked || tombstone["keys"] != nil {
				t.Fatalf("tombstone = %v", tombstone)
			}
		})
	}
}

func TestCancelAgent(t *testing.T) {
	tests := []struct {
		name     string
		setup    func(t *testing.T, h http.Handler, store *registry.MemoryStore) string
		wantCode int
		wantErr  string
	}{
		{"provisioning agent", registerAlice, http.StatusOK, ""},
		{"active agent", activateAlice, http.StatusConflict, codeAgentNotProvisioning},
		{"already cancelled", func(t *testing.T, h http.Handler, store *registry.MemoryStore) string {
			fqdn := registerAlice(t, h, store)
			if rec := do(t, h, http.MethodPost, "/api/v1/agent/"+fqdn+"/cancel", nil); rec.Code != http.StatusOK {
				t.Fatalf("first cancel = %d: %s", rec.Code, rec.Body.String())
			}
			return fqdn
		}, http.StatusConflict, codeAgentRevoked},
		{"retired", func(t *testing.T, h http.Handler, store *registry.MemoryStore) string {
			fqdn := activateAlice(t, h, store)
			retireInStore(t, store, fqdn)
			return fqdn
		}, http.StatusConflict, codeAgentRetired},
		{"unknown agent", func(*testing.T, http.Handler, *registry.MemoryStore) string { return "nobody." + testZone }, http.StatusNotFound, codeAgentNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, store := newTestServer(t, Deps{})
			fqdn := tt.setup(t, h, store)
			rec := do(t, h, http.MethodPost, "/api/v1/agent/"+fqdn+"/cancel", nil)
			if rec.Code != tt.wantCode {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tt.wantCode, rec.Body.String())
			}
			if tt.wantErr != "" {
				if got := decodeError(t, rec); got.Error != tt.wantErr {
					t.Fatalf("error = %q, want %q (%s)", got.Error, tt.wantErr, got.Message)
				}
				return
			}
			var res LifecycleResponse
			decodeJSON(t, rec, &res)
			if res.ID != fqdn || res.Status != "REVOKED" {
				t.Fatalf("response = %+v", res)
			}
			agent, err := store.Agent(t.Context(), fqdn)
			if err != nil {
				t.Fatal(err)
			}
			if agent.State != registry.StateRevoked || agent.RevocationReason != registry.ReasonCessationOfOperation {
				t.Fatalf("stored = %+v", agent)
			}
			if _, err := store.Challenge(t.Context(), fqdn); err == nil {
				t.Fatal("challenge still stored after cancellation")
			}
			rec = do(t, h, http.MethodPost, "/api/v1/agent/"+fqdn+"/challenge", ChallengeRequest{Nonce: "x", Signature: "eA"})
			if rec.Code != http.StatusConflict {
				t.Fatalf("challenge after cancel = %d, want 409: %s", rec.Code, rec.Body.String())
			}
		})
	}
}

// registerAlice registers alice and leaves her in PROVISIONING.
func registerAlice(t *testing.T, h http.Handler, _ *registry.MemoryStore) string {
	t.Helper()
	_, key := testAgentKey(t)
	return register(t, h, "alice", key).Domain
}

// activateAlice registers alice and answers her challenge.
func activateAlice(t *testing.T, h http.Handler, store *registry.MemoryStore) string {
	t.Helper()
	priv, key := testAgentKey(t)
	return activate(t, h, store, "alice", priv, key)
}

// retireInStore moves an ACTIVE agent to RETIRED directly in the store.
func retireInStore(t *testing.T, store *registry.MemoryStore, fqdn string) {
	t.Helper()
	agent, err := store.Agent(t.Context(), fqdn)
	if err != nil {
		t.Fatal(err)
	}
	if err := agent.Transition(registry.StateRetired, agent.LastTransitionAt.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateAgent(t.Context(), agent); err != nil {
		t.Fatal(err)
	}
}

func TestRevocationReason(t *testing.T) {
	tests := []struct {
		reason RevokeAgentRequestReason
		want   registry.RevocationReason
		ok     bool
	}{
		{OwnerRequest, registry.ReasonCessationOfOperation, true},
		{KeyCompromise, registry.ReasonKeyCompromise, true},
		{"", "", false},
		{"keyCompromise", "", false},
	}
	for _, tt := range tests {
		got, ok := revocationReason(tt.reason)
		if got != tt.want || ok != tt.ok {
			t.Errorf("revocationReason(%q) = %q, %v; want %q, %v", tt.reason, got, ok, tt.want, tt.ok)
		}
	}
}

func TestListAgents(t *testing.T) {
	_, key := testAgentKey(t)
	h, store := newTestServer(t, Deps{})

	t.Run("empty", func(t *testing.T) {
		rec := do(t, h, http.MethodGet, "/api/v1/agent", nil)
		var page AgentListResponse
		decodeJSON(t, rec, &page)
		if len(page.Agents) != 0 || page.NextCursor != "" {
			t.Fatalf("page = %+v", page)
		}
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
			t.Fatal(err)
		}
		if string(raw["agents"]) != "[]" {
			t.Errorf("agents on an empty page = %s, want []", raw["agents"])
		}
	})

	for _, name := range []string{"carol", "alice", "bob"} {
		register(t, h, name, key)
	}
	bob, err := store.Agent(t.Context(), "bob."+testZone)
	if err != nil {
		t.Fatal(err)
	}
	if err := bob.Revoke(registry.ReasonKeyCompromise, bob.LastTransitionAt.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateAgent(t.Context(), bob); err != nil {
		t.Fatal(err)
	}

	t.Run("ordered by name with the sdk fields", func(t *testing.T) {
		var page AgentListResponse
		decodeJSON(t, do(t, h, http.MethodGet, "/api/v1/agent", nil), &page)
		if len(page.Agents) != 3 || page.NextCursor != "" {
			t.Fatalf("page = %+v", page)
		}
		for i, want := range []string{"alice", "bob", "carol"} {
			item := page.Agents[i]
			if item.Domain != want+"."+testZone || item.ID != item.Domain || item.DomainDisplay != item.Domain || item.Environment != defaultEnvironment || item.CreatedAt.IsZero() || item.UpdatedAt.IsZero() {
				t.Errorf("item %d = %+v, want %s", i, item, want)
			}
		}
		if page.Agents[0].Status != statusVerification || page.Agents[1].Status != "REVOKED" {
			t.Errorf("statuses = %q %q", page.Agents[0].Status, page.Agents[1].Status)
		}
	})

	t.Run("paged", func(t *testing.T) {
		var first AgentListResponse
		decodeJSON(t, do(t, h, http.MethodGet, "/api/v1/agent?limit=2", nil), &first)
		if len(first.Agents) != 2 || first.NextCursor != "bob."+testZone {
			t.Fatalf("first page = %+v", first)
		}
		var second AgentListResponse
		decodeJSON(t, do(t, h, http.MethodGet, "/api/v1/agent?limit=2&cursor="+first.NextCursor, nil), &second)
		if len(second.Agents) != 1 || second.Agents[0].Domain != "carol."+testZone || second.NextCursor != "" {
			t.Fatalf("second page = %+v", second)
		}
		var past AgentListResponse
		decodeJSON(t, do(t, h, http.MethodGet, "/api/v1/agent?cursor=zzz", nil), &past)
		if len(past.Agents) != 0 {
			t.Fatalf("page past the last name = %+v", past)
		}
	})

	t.Run("refusals", func(t *testing.T) {
		for _, path := range []string{"/api/v1/agent?limit=0", "/api/v1/agent?limit=-1", "/api/v1/agent?limit=ten"} {
			rec := do(t, h, http.MethodGet, path, nil)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("GET %s = %d, want 400: %s", path, rec.Code, rec.Body.String())
			}
			if got := decodeError(t, rec); got.Error != codeInvalidRequest {
				t.Fatalf("GET %s error = %q", path, got.Error)
			}
		}
	})
}

func TestRetireAgent(t *testing.T) {
	tests := []struct {
		name     string
		setup    func(t *testing.T, h http.Handler, store *registry.MemoryStore) string
		body     any
		wantCode int
		wantErr  string
	}{
		{"active agent", activateAlice, RetireAgentRequest{AgentID: "alice." + testZone}, http.StatusOK, ""},
		{"empty body", activateAlice, nil, http.StatusOK, ""},
		{"already retired", func(t *testing.T, h http.Handler, store *registry.MemoryStore) string {
			fqdn := activateAlice(t, h, store)
			if rec := do(t, h, http.MethodPost, "/api/v1/agent/"+fqdn+"/retire", nil); rec.Code != http.StatusOK {
				t.Fatalf("first retire = %d: %s", rec.Code, rec.Body.String())
			}
			return fqdn
		}, RetireAgentRequest{}, http.StatusOK, ""},
		{"not json", activateAlice, "{", http.StatusBadRequest, codeInvalidRequest},
		{"agent_id is another agent", activateAlice, RetireAgentRequest{AgentID: "bob." + testZone}, http.StatusBadRequest, codeInvalidRequest},
		{"provisioning agent", registerAlice, RetireAgentRequest{}, http.StatusConflict, codeAgentNotActive},
		{"revoked agent", func(t *testing.T, h http.Handler, store *registry.MemoryStore) string {
			fqdn := activateAlice(t, h, store)
			if rec := do(t, h, http.MethodPost, "/api/v1/agent/"+fqdn+"/revoke", RevokeAgentRequest{Reason: OwnerRequest}); rec.Code != http.StatusOK {
				t.Fatalf("revoke = %d: %s", rec.Code, rec.Body.String())
			}
			return fqdn
		}, RetireAgentRequest{}, http.StatusConflict, codeAgentRevoked},
		{"unknown agent", func(*testing.T, http.Handler, *registry.MemoryStore) string { return "nobody." + testZone }, RetireAgentRequest{}, http.StatusNotFound, codeAgentNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, store := newTestServer(t, Deps{})
			fqdn := tt.setup(t, h, store)
			before, err := store.Agent(t.Context(), fqdn)
			if err != nil && tt.wantCode != http.StatusNotFound {
				t.Fatal(err)
			}
			rec := do(t, h, http.MethodPost, "/api/v1/agent/"+fqdn+"/retire", tt.body)
			if rec.Code != tt.wantCode {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tt.wantCode, rec.Body.String())
			}
			if tt.wantErr != "" {
				if got := decodeError(t, rec); got.Error != tt.wantErr {
					t.Fatalf("error = %q, want %q (%s)", got.Error, tt.wantErr, got.Message)
				}
				if before != nil {
					after, err := store.Agent(t.Context(), fqdn)
					if err != nil || after.State != before.State {
						t.Fatalf("a refused retire changed the state: %+v, %v", after, err)
					}
				}
				return
			}
			var res LifecycleResponse
			decodeJSON(t, rec, &res)
			if res.ID != fqdn || res.Status != "RETIRED" {
				t.Fatalf("response = %+v", res)
			}
			agent, err := store.Agent(t.Context(), fqdn)
			if err != nil {
				t.Fatal(err)
			}
			if agent.State != registry.StateRetired || agent.RevocationReason != "" {
				t.Fatalf("stored = %+v", agent)
			}
			if before.State == registry.StateRetired && !agent.LastTransitionAt.Equal(before.LastTransitionAt) {
				t.Fatalf("a second retire moved LastTransitionAt from %v to %v", before.LastTransitionAt, agent.LastTransitionAt)
			}

			var detail AgentDetail
			decodeJSON(t, do(t, h, http.MethodGet, "/api/v1/agent/"+fqdn+"/status", nil), &detail)
			if detail.Status != "RETIRED" || detail.ProtocolStatus.State != RETIRED || detail.ProtocolStatus.RevocationReason != "" || !detail.RevokedAt.IsZero() {
				t.Fatalf("detail = %+v", detail)
			}

			var page EventListResponse
			decodeJSON(t, do(t, h, http.MethodGet, "/api/v1/agent/"+fqdn+"/events", nil), &page)
			retirements := 0
			for _, e := range page.Events {
				if e.EventType == "RETIREMENT" {
					retirements++
				}
			}
			if retirements != 1 || page.Events[0].EventType != "RETIREMENT" || page.Events[0].ActorID != "anonymous" {
				t.Fatalf("events = %+v, want one RETIREMENT, newest", page.Events)
			}

			rec = getHosted(t, h, http.MethodGet, fqdn, registry.OperationalKeyPath)
			if rec.Code != http.StatusOK {
				t.Fatalf("JWKS after retirement = %d, want 200: %s", rec.Code, rec.Body.String())
			}
			var set keySet
			if err := json.Unmarshal(rec.Body.Bytes(), &set); err != nil || len(set.Keys) != 1 {
				t.Fatalf("JWKS after retirement = %s, %v", rec.Body.String(), err)
			}

			rec = do(t, h, http.MethodPost, "/api/v1/agent/"+fqdn+"/revoke", RevokeAgentRequest{Reason: KeyCompromise})
			if rec.Code != http.StatusConflict || decodeError(t, rec).Error != codeAgentRetired {
				t.Fatalf("revoke after retire = %d: %s", rec.Code, rec.Body.String())
			}
			rec = do(t, h, http.MethodPost, "/api/v1/agent/"+fqdn+"/cancel", nil)
			if rec.Code != http.StatusConflict || decodeError(t, rec).Error != codeAgentRetired {
				t.Fatalf("cancel after retire = %d: %s", rec.Code, rec.Body.String())
			}
		})
	}
}
