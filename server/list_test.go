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
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/server/generated"
)

// list reads one page of the list route with the given query and
// returns the response.
func list(t *testing.T, h http.Handler, query url.Values) *http.Response {
	t.Helper()
	target := "/v2/agent"
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	return serve(t, h, httptest.NewRequest(http.MethodGet, target, nil))
}

// decodePage decodes a 200 answer of the list route both as the
// contract's type and as a map, for checks on which keys are present.
func decodePage(t *testing.T, resp *http.Response) (generated.AgentListResponse, map[string]any) {
	t.Helper()
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	var page generated.AgentListResponse
	require.NoError(t, json.Unmarshal(body, &page))
	var raw map[string]any
	require.NoError(t, json.Unmarshal(body, &raw))
	return page, raw
}

func pageNames(page generated.AgentListResponse) []string {
	var names []string
	for _, a := range page.Agents {
		names = append(names, a.Id)
	}
	return names
}

// TestListAgentsEmpty: an empty registry answers an empty list, present
// as a list and not null, with no cursor.
func TestListAgentsEmpty(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: anonymous, Registry: r})
	page, raw := decodePage(t, list(t, h, nil))
	assert.Empty(t, page.Agents)
	assert.Equal(t, []any{}, raw["agents"], "agents is an empty list, not absent or null")
	assert.NotContains(t, raw, "next_cursor")
	assert.Nil(t, page.NextCursor)
}

// TestListAgentsPages puts three agents in the store directly and reads
// them two at a time: the first page holds the first two in FQDN order
// and a cursor, the cursor gives the third and no cursor.
func TestListAgentsPages(t *testing.T) {
	r, store := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: anonymous, Registry: r})
	for _, fqdn := range []string{"c.agents.example.test", "a.agents.example.test", "xn--bcher-kva.agents.example.test"} {
		require.NoError(t, store.CreateAgent(t.Context(), registry.NewAgent(fqdn, t0)))
	}

	first, raw := decodePage(t, list(t, h, url.Values{"limit": {"2"}}))
	assert.Equal(t, []string{"a.agents.example.test", "c.agents.example.test"}, pageNames(first))
	require.NotNil(t, first.NextCursor, "two agents of three: a next page exists")
	assert.Contains(t, raw, "next_cursor")
	assert.Equal(t, encodeCursor("c.agents.example.test"), *first.NextCursor, "the cursor names the last agent returned")

	second, raw := decodePage(t, list(t, h, url.Values{"limit": {"2"}, "cursor": {*first.NextCursor}}))
	assert.Equal(t, []string{"xn--bcher-kva.agents.example.test"}, pageNames(second))
	assert.Nil(t, second.NextCursor, "the last page has no cursor")
	assert.NotContains(t, raw, "next_cursor")
	assert.Equal(t, "bücher.agents.example.test", second.Agents[0].DomainDisplay)

	t.Run("a page of exactly the rest has no cursor", func(t *testing.T) {
		page, _ := decodePage(t, list(t, h, url.Values{"limit": {"3"}}))
		assert.Len(t, page.Agents, 3)
		assert.Nil(t, page.NextCursor)
	})
	t.Run("the default limit covers them", func(t *testing.T) {
		page, _ := decodePage(t, list(t, h, nil))
		assert.Len(t, page.Agents, 3)
		assert.Nil(t, page.NextCursor)
	})
	t.Run("a cursor past the end gives an empty page", func(t *testing.T) {
		page, raw := decodePage(t, list(t, h, url.Values{"cursor": {encodeCursor("z.agents.example.test")}}))
		assert.Empty(t, page.Agents)
		assert.NotContains(t, raw, "next_cursor")
	})
}

// TestListAgentsItem registers an agent through the route and checks its
// entry: the SDK's fields, with status VERIFICATION for PROVISIONING,
// environment present and empty, and the times the registry recorded.
func TestListAgentsItem(t *testing.T) {
	now := t0
	r, store := newRegistryWithClock(t, "agents.example.test", "example.test", func() time.Time { return now })
	h := New(Deps{Authenticator: anonymous, Registry: r})
	created := create(t, h, `{"managed":true,"name":"Alice's agent","public_key":`+string(publicJWK(t))+`}`)
	created.Body.Close()
	require.Equal(t, http.StatusCreated, created.StatusCode)
	const fqdn = "abababababababab.agents.example.test"

	page, raw := decodePage(t, list(t, h, nil))
	require.Len(t, page.Agents, 1)
	item := page.Agents[0]
	assert.Equal(t, fqdn, item.Id)
	assert.Equal(t, fqdn, item.Domain)
	assert.Equal(t, fqdn, item.DomainDisplay)
	assert.Equal(t, generated.RegistryStatusVERIFICATION, item.Status)
	assert.Empty(t, item.Environment)
	assert.WithinDuration(t, t0, item.CreatedAt, 0)
	assert.WithinDuration(t, t0, item.UpdatedAt, 0)
	agents, _ := raw["agents"].([]any)
	require.Len(t, agents, 1)
	entry, _ := agents[0].(map[string]any)
	for _, field := range []string{"id", "domain", "domain_display", "environment", "status", "created_at", "updated_at"} {
		assert.Contains(t, entry, field)
	}
	assert.Len(t, entry, 7, "the entry carries the Agent schema's fields and nothing else")

	// updated_at follows a transition, created_at does not.
	t1 := t0.Add(time.Minute)
	agent, err := store.GetAgent(t.Context(), fqdn)
	require.NoError(t, err)
	require.NoError(t, agent.Revoke("keyCompromise", t1))
	agent.Cancelled = true
	require.NoError(t, store.UpdateAgent(t.Context(), agent))
	page, _ = decodePage(t, list(t, h, nil))
	require.Len(t, page.Agents, 1)
	assert.Equal(t, generated.RegistryStatusCANCELLED, page.Agents[0].Status, "cancelled before its ISSUANCE was submitted")
	assert.WithinDuration(t, t0, page.Agents[0].CreatedAt, 0)
	assert.WithinDuration(t, t1, page.Agents[0].UpdatedAt, 0)
}

func TestListAgentsRefusals(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: anonymous, Registry: r})

	for name, tc := range map[string]struct {
		query url.Values
		code  string
	}{
		"limit zero":            {url.Values{"limit": {"0"}}, "bad_request"},
		"limit negative":        {url.Values{"limit": {"-1"}}, "bad_request"},
		"limit over the cap":    {url.Values{"limit": {"201"}}, "bad_request"},
		"limit not a number":    {url.Values{"limit": {"ten"}}, "bad_request"},
		"cursor not base64url":  {url.Values{"cursor": {"%%"}}, "invalid_cursor"},
		"cursor not a name":     {url.Values{"cursor": {"not-a-cursor"}}, "invalid_cursor"},
		"cursor not normalised": {url.Values{"cursor": {encodeCursor("A.Agents.Example.Test.")}}, "invalid_cursor"},
		"cursor empty name":     {url.Values{"cursor": {""}}, "invalid_cursor"},
	} {
		t.Run(name, func(t *testing.T) {
			resp := list(t, h, tc.query)
			defer resp.Body.Close()
			require.Equal(t, http.StatusBadRequest, resp.StatusCode)
			assert.Equal(t, tc.code, decodeError(t, resp).Error)
		})
	}
	t.Run("the limit and the cursor are both fine", func(t *testing.T) {
		resp := list(t, h, url.Values{"limit": {"200"}, "cursor": {encodeCursor("a.agents.example.test")}})
		defer resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
	})
	t.Run("no authenticator", func(t *testing.T) {
		resp := list(t, New(Deps{Registry: r}), nil)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	})
	t.Run("no registry", func(t *testing.T) {
		resp := list(t, New(Deps{Authenticator: anonymous}), nil)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusInternalServerError, resp.StatusCode)
		assert.Equal(t, "internal", decodeError(t, resp).Error)
	})
}

// TestListAgentsWithSDK pages through the list with dnsid-go's client,
// the way the CLI's agent list does, and sees every agent once.
func TestListAgentsWithSDK(t *testing.T) {
	t.Skip(skipSDK)
	r, store := newRegistry(t, "agents.example.test", "example.test")
	srv := httptest.NewServer(New(Deps{Authenticator: anonymous, Registry: r}))
	defer srv.Close()
	for _, fqdn := range []string{"b.agents.example.test", "a.agents.example.test", "c.agents.example.test"} {
		require.NoError(t, store.CreateAgent(t.Context(), registry.NewAgent(fqdn, t0)))
	}
	client, err := dnsid.NewRegistryClientWithOptions(srv.URL, dnsid.WithRegistryHTTPClient(srv.Client()))
	require.NoError(t, err)

	var seen []string
	cursor := ""
	for range 5 {
		page, err := client.ListAgents(t.Context(), &dnsid.ListAgentsOptions{Limit: 2, Cursor: cursor})
		require.NoError(t, err)
		for _, a := range page.Agents {
			seen = append(seen, a.ID)
			assert.Equal(t, a.ID, a.Domain)
			assert.Equal(t, "PENDING", a.Status)
			assert.WithinDuration(t, t0, a.CreatedAt, 0)
		}
		if cursor = page.NextCursor; cursor == "" {
			break
		}
	}
	assert.Equal(t, []string{"a.agents.example.test", "b.agents.example.test", "c.agents.example.test"}, seen)

	_, err = client.ListAgents(t.Context(), &dnsid.ListAgentsOptions{Cursor: "not-a-cursor"})
	var apiErr *dnsid.RegistryAPIError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, http.StatusBadRequest, apiErr.StatusCode)
	assert.Equal(t, "invalid_cursor", apiErr.Code)
}
