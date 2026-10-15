package server

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"testing"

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
