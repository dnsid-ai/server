package server

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/server/generated"
)

// getEvents fetches the events route for fqdn with the query given, such
// as "limit=2", and returns the response.
func getEvents(t *testing.T, h http.Handler, fqdn, query string) *http.Response {
	t.Helper()
	target := "/api/v1/agent/" + fqdn + "/events"
	if query != "" {
		target += "?" + query
	}
	return serve(t, h, httptest.NewRequest(http.MethodGet, target, nil))
}

// decodeEvents decodes a 200 answer of the events route both as the
// contract's type and as a map, for checks on which keys are present.
func decodeEvents(t *testing.T, resp *http.Response) (generated.EventListResponse, map[string]any) {
	t.Helper()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.Equalf(t, http.StatusOK, resp.StatusCode, "body: %s", body)
	require.NoError(t, err)
	var page generated.EventListResponse
	require.NoError(t, json.Unmarshal(body, &page))
	var raw map[string]any
	require.NoError(t, json.Unmarshal(body, &raw))
	return page, raw
}

// TestGetAgentEvents is the done-when check of step 5.4 on the server
// side: a fresh agent has one event, CREATED, with the sequence number
// as its id, the agent's name, the registration time, no cursor and
// none of the fields this server does not have, under any spelling of
// the name.
func TestGetAgentEvents(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "example.test")
	h := New(Deps{Authenticator: Anonymous{}, Registry: r})
	fqdn := registerAgent(t, h)

	for _, name := range []string{fqdn, "ABABABABABABABAB.Agents.Example.TEST."} {
		page, raw := decodeEvents(t, getEvents(t, h, name, ""))
		require.Len(t, page.Events, 1)
		e := page.Events[0]
		assert.Equal(t, "1", e.Id, "the first event of a fresh store")
		assert.Equal(t, fqdn, e.AgentId, "the name as stored, whatever the spelling asked for")
		assert.Equal(t, generated.EventTypeCREATED, e.EventType)
		assert.WithinDuration(t, t0, e.CreatedAt, 0)
		assert.Nil(t, e.ActorId)
		assert.Nil(t, e.Details)
		assert.Nil(t, page.NextCursor)
		assert.NotContains(t, raw, "next_cursor", "absent on the last page, not null")
		event := raw["events"].([]any)[0].(map[string]any)
		assert.NotContains(t, event, "actor_id")
		assert.NotContains(t, event, "details")
		assert.Equal(t, t0.Format(time.RFC3339), event["created_at"], "RFC 3339")
	}
}

// TestGetAgentEventsPaging puts three events in the store and pages
// them two at a time: the first page carries a cursor, the second holds
// the third event and no cursor, and the event types follow the states
// entered.
func TestGetAgentEventsPaging(t *testing.T) {
	r, store := newRegistry(t, "agents.example.test", "example.test")
	h := New(Deps{Authenticator: Anonymous{}, Registry: r})
	fqdn := registerAgent(t, h)
	t1, t2 := t0.Add(time.Hour), t0.Add(2*time.Hour)
	require.NoError(t, store.AppendEvent(t.Context(), &registry.Event{FQDN: fqdn, From: dnsidlog.AgentStateProvisioning, To: dnsidlog.AgentStateActive, At: t1}))
	require.NoError(t, store.AppendEvent(t.Context(), &registry.Event{FQDN: fqdn, From: dnsidlog.AgentStateActive, To: dnsidlog.AgentStateRevoked, At: t2, RevocationReason: "keyCompromise"}))

	first, raw := decodeEvents(t, getEvents(t, h, fqdn, "limit=2"))
	require.Len(t, first.Events, 2)
	assert.Equal(t, "1", first.Events[0].Id)
	assert.Equal(t, generated.EventTypeCREATED, first.Events[0].EventType)
	assert.Equal(t, "2", first.Events[1].Id)
	assert.Equal(t, generated.EventTypeREADY, first.Events[1].EventType)
	assert.WithinDuration(t, t1, first.Events[1].CreatedAt, 0)
	require.NotNil(t, first.NextCursor, "another page follows")
	assert.Contains(t, raw, "next_cursor")
	decoded, err := base64.RawURLEncoding.DecodeString(*first.NextCursor)
	require.NoError(t, err, "the cursor is base64url")
	assert.Equal(t, "2", string(decoded), "of the last event's sequence number")

	second, raw := decodeEvents(t, getEvents(t, h, fqdn, "limit=2&cursor="+url.QueryEscape(*first.NextCursor)))
	require.Len(t, second.Events, 1)
	assert.Equal(t, "3", second.Events[0].Id)
	assert.Equal(t, generated.EventTypeREVOKED, second.Events[0].EventType)
	assert.WithinDuration(t, t2, second.Events[0].CreatedAt, 0)
	assert.Nil(t, second.Events[0].Details, "the reason is on the status route")
	assert.Nil(t, second.NextCursor)
	assert.NotContains(t, raw, "next_cursor")

	t.Run("a page that ends exactly at the last event has no cursor", func(t *testing.T) {
		page, _ := decodeEvents(t, getEvents(t, h, fqdn, "limit=3"))
		assert.Len(t, page.Events, 3)
		assert.Nil(t, page.NextCursor)
	})
	t.Run("the default limit is the whole short history", func(t *testing.T) {
		page, _ := decodeEvents(t, getEvents(t, h, fqdn, ""))
		assert.Len(t, page.Events, 3)
	})
	t.Run("a cursor past the end gives an empty page", func(t *testing.T) {
		page, raw := decodeEvents(t, getEvents(t, h, fqdn, "cursor="+encodeCursor(3)))
		assert.Empty(t, page.Events)
		assert.Equal(t, []any{}, raw["events"], "an empty list, not null")
		assert.Nil(t, page.NextCursor)
	})
}

// TestGetAgentEventsRefusals: a limit the document refuses and a cursor
// this server did not answer are 400 with their codes, an unknown or
// invalid name is 404, a request without a principal is 401, and a
// server without a registry is 500.
func TestGetAgentEventsRefusals(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: Anonymous{}, Registry: r})
	fqdn := registerAgent(t, h)

	for name, query := range map[string]string{
		"limit 0":            "limit=0",
		"limit 501":          "limit=501",
		"limit negative":     "limit=-1",
		"limit not a number": "limit=many",
	} {
		t.Run(name, func(t *testing.T) {
			resp := getEvents(t, h, fqdn, query)
			defer resp.Body.Close()
			require.Equal(t, http.StatusBadRequest, resp.StatusCode)
			body := decodeError(t, resp)
			assert.Equal(t, "bad_request", body.Error)
			assert.Contains(t, body.Message, "limit")
		})
	}
	for name, cursor := range map[string]string{
		"not base64":       "not%20a%20cursor",
		"not a number":     base64.RawURLEncoding.EncodeToString([]byte("two")),
		"zero":             base64.RawURLEncoding.EncodeToString([]byte("0")),
		"negative":         base64.RawURLEncoding.EncodeToString([]byte("-1")),
		"padded":           base64.URLEncoding.EncodeToString([]byte("2")),
		"the hosted shape": base64.RawURLEncoding.EncodeToString([]byte(`{"t":1,"id":"x"}`)),
	} {
		t.Run("cursor "+name, func(t *testing.T) {
			resp := getEvents(t, h, fqdn, "cursor="+cursor)
			defer resp.Body.Close()
			require.Equal(t, http.StatusBadRequest, resp.StatusCode)
			body := decodeError(t, resp)
			assert.Equal(t, "invalid_cursor", body.Error)
		})
	}
	for name, fqdn := range map[string]string{
		"unknown agent":        "nobody.agents.example.test",
		"not a name":           "not%20a%20name",
		"label too long":       strings.Repeat("a", 64) + ".agents.example.test",
		"reserved for nothing": "no-such-agent.invalid",
	} {
		t.Run(name, func(t *testing.T) {
			resp := getEvents(t, h, fqdn, "")
			defer resp.Body.Close()
			require.Equal(t, http.StatusNotFound, resp.StatusCode)
			body := decodeError(t, resp)
			assert.Equal(t, "not_found", body.Error)
			assert.Contains(t, body.Message, "no agent")
		})
	}
	t.Run("no authenticator", func(t *testing.T) {
		resp := getEvents(t, New(Deps{Registry: r}), fqdn, "")
		defer resp.Body.Close()
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	})
	t.Run("no registry", func(t *testing.T) {
		resp := getEvents(t, New(Deps{Authenticator: Anonymous{}}), fqdn, "")
		defer resp.Body.Close()
		assert.Equal(t, http.StatusInternalServerError, resp.StatusCode)
		assert.Equal(t, "internal", decodeError(t, resp).Error)
	})
}

// TestEventType pins the mapping: CREATED for the registration and the
// registry status name of the state entered otherwise.
func TestEventType(t *testing.T) {
	cases := []struct {
		from, to dnsidlog.AgentState
		want     generated.EventType
	}{
		{dnsidlog.AgentStatePending, dnsidlog.AgentStateProvisioning, generated.EventTypeCREATED},
		{dnsidlog.AgentStatePending, dnsidlog.AgentStateRevoked, generated.EventTypeREVOKED},
		{dnsidlog.AgentStateProvisioning, dnsidlog.AgentStateActive, generated.EventTypeREADY},
		{dnsidlog.AgentStateProvisioning, dnsidlog.AgentStateRevoked, generated.EventTypeREVOKED},
		{dnsidlog.AgentStateActive, dnsidlog.AgentStateRetired, generated.EventTypeRETIRED},
		{dnsidlog.AgentStateActive, dnsidlog.AgentStateRevoked, generated.EventTypeREVOKED},
	}
	for _, tc := range cases {
		assert.Equalf(t, tc.want, eventType(&registry.Event{From: tc.from, To: tc.to}), "%s to %s", tc.from, tc.to)
	}
}

// TestGetAgentEventsWithSDK reads the events through dnsid-go's client,
// the way an operator's tool does: the first page's NextCursor leads to
// the second, whose NextCursor is nil.
func TestGetAgentEventsWithSDK(t *testing.T) {
	r, store := newRegistry(t, "agents.example.test", "example.test")
	srv := httptest.NewServer(New(Deps{Authenticator: Anonymous{}, Registry: r}))
	defer srv.Close()
	client, err := dnsid.NewRegistryClientWithOptions(srv.URL, dnsid.WithRegistryHTTPClient(srv.Client()))
	require.NoError(t, err)
	created, err := client.CreateAgent(t.Context(), &dnsid.CreateAgentRequest{Managed: true, PublicKey: dnsid.GenerateEd25519KeyProvider().JWK()})
	require.NoError(t, err)
	require.NoError(t, store.AppendEvent(t.Context(), &registry.Event{FQDN: created.Domain, From: dnsidlog.AgentStateProvisioning, To: dnsidlog.AgentStateActive, At: t0.Add(time.Hour)}))

	first, err := client.GetAgentEvents(t.Context(), created.Domain, &dnsid.EventListOptions{Limit: 1})
	require.NoError(t, err)
	require.Len(t, first.Events, 1)
	assert.Equal(t, created.ID, first.Events[0].AgentID)
	assert.Equal(t, "CREATED", first.Events[0].EventType)
	assert.WithinDuration(t, t0, first.Events[0].CreatedAt, 0)
	assert.Nil(t, first.Events[0].ActorID)
	assert.Nil(t, first.Events[0].Details)
	require.NotNil(t, first.NextCursor)

	second, err := client.GetAgentEvents(t.Context(), created.Domain, &dnsid.EventListOptions{Limit: 1, Cursor: *first.NextCursor})
	require.NoError(t, err)
	require.Len(t, second.Events, 1)
	assert.Equal(t, "READY", second.Events[0].EventType)
	assert.Nil(t, second.NextCursor, "the SDK reads an absent next_cursor as nil")

	all, err := client.GetAgentEvents(t.Context(), created.Domain, nil)
	require.NoError(t, err)
	assert.Len(t, all.Events, 2)

	_, err = client.GetAgentEvents(t.Context(), "nobody.agents.example.test", nil)
	var apiErr *dnsid.RegistryAPIError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, http.StatusNotFound, apiErr.StatusCode)
	assert.Equal(t, "not_found", apiErr.Code)

	_, err = client.GetAgentEvents(t.Context(), created.Domain, &dnsid.EventListOptions{Cursor: "nope"})
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, http.StatusBadRequest, apiErr.StatusCode)
	assert.Equal(t, "invalid_cursor", apiErr.Code)
}
