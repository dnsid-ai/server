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
		names = append(names, a.Fqdn)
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
	assert.NotContains(t, raw, "next_token")
	assert.Nil(t, page.NextToken)
}

// TestListAgentsPages puts three agents in the store directly and reads
// them two at a time: the first page holds the first two in FQDN order
// and a token, the token gives the third and no token.
func TestListAgentsPages(t *testing.T) {
	r, store := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: anonymous, Registry: r})
	for _, fqdn := range []string{"c.agents.example.test", "a.agents.example.test", "xn--bcher-kva.agents.example.test"} {
		require.NoError(t, store.CreateAgent(t.Context(), registry.NewAgent(fqdn, t0)))
	}

	first, raw := decodePage(t, list(t, h, url.Values{"limit": {"2"}}))
	assert.Equal(t, []string{"a.agents.example.test", "c.agents.example.test"}, pageNames(first))
	require.NotNil(t, first.NextToken, "two agents of three: a next page exists")
	assert.Contains(t, raw, "next_token")

	second, raw := decodePage(t, list(t, h, url.Values{"limit": {"2"}, "next": {*first.NextToken}}))
	assert.Equal(t, []string{"xn--bcher-kva.agents.example.test"}, pageNames(second))
	assert.Nil(t, second.NextToken, "the last page has no token")
	assert.NotContains(t, raw, "next_token")
	assert.Equal(t, "bücher.agents.example.test", second.Agents[0].FqdnDisplay)

	t.Run("a page of exactly the rest has no token", func(t *testing.T) {
		page, _ := decodePage(t, list(t, h, url.Values{"limit": {"3"}}))
		assert.Len(t, page.Agents, 3)
		assert.Nil(t, page.NextToken)
	})
	t.Run("the default limit covers them", func(t *testing.T) {
		page, _ := decodePage(t, list(t, h, nil))
		assert.Len(t, page.Agents, 3)
		assert.Nil(t, page.NextToken)
	})
	t.Run("the limit may change between pages", func(t *testing.T) {
		one, _ := decodePage(t, list(t, h, url.Values{"limit": {"1"}}))
		require.NotNil(t, one.NextToken)
		rest, _ := decodePage(t, list(t, h, url.Values{"limit": {"5"}, "next": {*one.NextToken}}))
		assert.Equal(t, []string{"c.agents.example.test", "xn--bcher-kva.agents.example.test"}, pageNames(rest))
	})
	t.Run("fqdn starts at a name, or the next one", func(t *testing.T) {
		page, _ := decodePage(t, list(t, h, url.Values{"fqdn": {"C.Agents.Example.Test."}, "limit": {"1"}}))
		assert.Equal(t, []string{"c.agents.example.test"}, pageNames(page))
		page, _ = decodePage(t, list(t, h, url.Values{"fqdn": {"b"}, "limit": {"1"}}))
		assert.Equal(t, []string{"c.agents.example.test"}, pageNames(page))
		page, raw := decodePage(t, list(t, h, url.Values{"fqdn": {"z"}}))
		assert.Empty(t, page.Agents)
		assert.NotContains(t, raw, "next_token")
	})
}

// listAgents stores, by name, an agent per state the list tells apart,
// created a second apart in name order and moved in reverse order.
//
//	a  PROVISIONING                      created t0+0s  at t0+9s
//	b  ACTIVE                            created t0+1s  at t0+8s  zone other.test
//	c  REVOKED keyCompromise             created t0+2s  at t0+7s
//	d  REVOKED, cancelled                created t0+3s  at t0+6s
//	e  RETIRED                           created t0+4s  at t0+5s
func listAgents(t *testing.T, store registry.Store) {
	t.Helper()
	for i, f := range []struct {
		name   string
		state  dnsidlog.AgentState
		reason string
		zone   string
	}{
		{"a", dnsidlog.AgentStateProvisioning, "", ""},
		{"b", dnsidlog.AgentStateActive, "", "other.test"},
		{"c", dnsidlog.AgentStateRevoked, "keyCompromise", ""},
		{"d", dnsidlog.AgentStateRevoked, "cessationOfOperation", ""},
		{"e", dnsidlog.AgentStateRetired, "", ""},
	} {
		a := registry.NewAgent(f.name+".agents.example.test", t0.Add(time.Duration(i)*time.Second))
		a.StreamID, a.State, a.RevocationReason = f.name+"-stream", f.state, f.reason
		a.LastTransitionAt = t0.Add(time.Duration(9-i) * time.Second)
		a.Cancelled = f.name == "d"
		a.Zone = "agents.example.test"
		if f.zone != "" {
			a.Zone = f.zone
		}
		require.NoError(t, store.CreateAgent(t.Context(), a))
	}
}

// short is the first label of each listed agent's name.
func short(page generated.AgentListResponse) []string {
	var out []string
	for _, a := range page.Agents {
		out = append(out, strings.SplitN(a.Fqdn, ".", 2)[0])
	}
	return out
}

// TestListAgentsFilters checks the default, each filter and the
// revocation_reason rule through the route.
func TestListAgentsFilters(t *testing.T) {
	r, store := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: anonymous, Registry: r})
	listAgents(t, store)
	at := func(sec int) string { return t0.Add(time.Duration(sec) * time.Second).Format(time.RFC3339) }

	for name, tc := range map[string]struct {
		query url.Values
		want  []string
	}{
		"default: not ended, not cancelled": {nil, []string{"a", "b"}},
		"REVOKED":                           {url.Values{"state": {"REVOKED"}}, []string{"c"}},
		"REVOKED and cancelled":             {url.Values{"state": {"REVOKED"}, "include_cancelled": {"true"}}, []string{"c", "d"}},
		"include_cancelled alone":           {url.Values{"include_cancelled": {"true"}}, []string{"a", "b"}},
		"two states":                        {url.Values{"state": {"RETIRED", "ACTIVE", "RETIRED"}}, []string{"b", "e"}},
		"reason alone means REVOKED":        {url.Values{"revocation_reason": {"keyCompromise"}}, []string{"c"}},
		"reason of a cancel":                {url.Values{"revocation_reason": {"cessationOfOperation"}, "include_cancelled": {"true"}}, nil},
		"reason with another state":         {url.Values{"revocation_reason": {"keyCompromise"}, "state": {"ACTIVE"}}, nil},
		"zone":                              {url.Values{"zone": {"Other.Test."}}, []string{"b"}},
		"created since":                     {url.Values{"created_since": {at(1)}, "state": {"ACTIVE", "REVOKED", "RETIRED"}}, []string{"b", "c", "e"}},
		"created before":                    {url.Values{"created_before": {at(1)}}, []string{"a"}},
		"transitioned since":                {url.Values{"transitioned_since": {at(9)}}, []string{"a"}},
		"transitioned before":               {url.Values{"transitioned_before": {at(9)}}, []string{"b"}},
	} {
		t.Run(name, func(t *testing.T) {
			page, _ := decodePage(t, list(t, h, tc.query))
			assert.Equal(t, tc.want, short(page))
		})
	}
	t.Run("rows carry their zone", func(t *testing.T) {
		page, _ := decodePage(t, list(t, h, nil))
		require.Len(t, page.Agents, 2)
		assert.Equal(t, "agents.example.test", page.Agents[0].Zone)
		assert.Equal(t, "other.test", page.Agents[1].Zone)
	})
}

// TestListAgentsWalks walks every sort and direction a row at a time with
// the token and checks the order, the tie-break and that each row is read
// once.
func TestListAgentsWalks(t *testing.T) {
	r, store := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: anonymous, Registry: r})
	listAgents(t, store)
	all := url.Values{"state": {"PROVISIONING", "ACTIVE", "REVOKED", "RETIRED"}, "include_cancelled": {"true"}}

	for _, tc := range []struct {
		sort, order string
		want        []string
	}{
		{"fqdn", "asc", []string{"a", "b", "c", "d", "e"}},
		{"fqdn", "desc", []string{"e", "d", "c", "b", "a"}},
		{"created_at", "asc", []string{"a", "b", "c", "d", "e"}},
		{"created_at", "desc", []string{"e", "d", "c", "b", "a"}},
		{"last_transition_at", "asc", []string{"e", "d", "c", "b", "a"}},
		{"last_transition_at", "desc", []string{"a", "b", "c", "d", "e"}},
	} {
		t.Run(tc.sort+" "+tc.order, func(t *testing.T) {
			var got []string
			query := url.Values{"sort": {tc.sort}, "order": {tc.order}, "limit": {"1"}}
			for k, v := range all {
				query[k] = v
			}
			for range 10 {
				page, _ := decodePage(t, list(t, h, query))
				got = append(got, short(page)...)
				if page.NextToken == nil {
					break
				}
				query.Set("next", *page.NextToken)
			}
			assert.Equal(t, tc.want, got)
		})
	}

	t.Run("ties break on the name, then the stream", func(t *testing.T) {
		for _, name := range []string{"y", "x"} {
			a := registry.NewAgent(name+".agents.example.test", t0)
			a.StreamID = "s"
			require.NoError(t, store.CreateAgent(t.Context(), a))
		}
		page, _ := decodePage(t, list(t, h, url.Values{"sort": {"created_at"}, "created_before": {t0.Add(time.Second).Format(time.RFC3339)}}))
		assert.Equal(t, []string{"a", "x", "y"}, short(page))
		page, _ = decodePage(t, list(t, h, url.Values{"sort": {"created_at"}, "order": {"desc"}, "created_before": {t0.Add(time.Second).Format(time.RFC3339)}}))
		assert.Equal(t, []string{"y", "x", "a"}, short(page))
	})
}

// TestListAgentsItem registers an agent through the route and checks its
// entry: the agent as the status route answers it, with the times the
// registry recorded.
func TestListAgentsItem(t *testing.T) {
	now := t0
	r, store := newRegistryWithClock(t, "agents.example.test", "example.test", func() time.Time { return now })
	h := New(Deps{Authenticator: anonymous, Registry: r})
	created := create(t, h, `{"display_name":"Alice's agent","public_key":`+string(publicJWK(t))+`}`)
	created.Body.Close()
	require.Equal(t, http.StatusCreated, created.StatusCode)
	const fqdn = "abababababababab.agents.example.test"

	page, raw := decodePage(t, list(t, h, nil))
	require.Len(t, page.Agents, 1)
	item := page.Agents[0]
	assert.Equal(t, fqdn, item.Fqdn)
	assert.Equal(t, generated.AgentStatePROVISIONING, item.State)
	assert.WithinDuration(t, t0, item.CreatedAt, 0)
	assert.WithinDuration(t, t0, item.LastTransitionAt, 0)
	agents, _ := raw["agents"].([]any)
	require.Len(t, agents, 1)
	_, detail := decodeAgent(t, getAgent(t, h, fqdn))
	assert.Equal(t, detail, agents[0], "the entry is the agent as the status route answers it")

	// last_transition_at follows a transition, created_at does not.
	t1 := t0.Add(time.Minute)
	agent, err := store.GetAgent(t.Context(), fqdn)
	require.NoError(t, err)
	require.NoError(t, agent.Revoke("keyCompromise", t1))
	agent.Cancelled = true
	require.NoError(t, store.UpdateAgent(t.Context(), agent))
	page, _ = decodePage(t, list(t, h, nil))
	assert.Empty(t, page.Agents, "a cancelled agent is left out by default")
	page, _ = decodePage(t, list(t, h, url.Values{"state": {"REVOKED"}, "include_cancelled": {"true"}}))
	require.Len(t, page.Agents, 1)
	assert.True(t, page.Agents[0].Cancelled, "cancelled before its ISSUANCE was submitted")
	assert.Equal(t, generated.AgentStateREVOKED, page.Agents[0].State)
	assert.WithinDuration(t, t0, page.Agents[0].CreatedAt, 0)
	assert.WithinDuration(t, t1, page.Agents[0].LastTransitionAt, 0)
}

func TestListAgentsRefusals(t *testing.T) {
	r, store := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: anonymous, Registry: r})
	for _, fqdn := range []string{"a.agents.example.test", "b.agents.example.test"} {
		require.NoError(t, store.CreateAgent(t.Context(), registry.NewAgent(fqdn, t0)))
	}
	first, _ := decodePage(t, list(t, h, url.Values{"limit": {"1"}}))
	require.NotNil(t, first.NextToken)
	token := *first.NextToken

	for name, tc := range map[string]struct {
		query url.Values
		code  string
	}{
		"limit zero":                {url.Values{"limit": {"0"}}, "bad_request"},
		"limit negative":            {url.Values{"limit": {"-1"}}, "bad_request"},
		"limit over the cap":        {url.Values{"limit": {"201"}}, "bad_request"},
		"limit not a number":        {url.Values{"limit": {"ten"}}, "bad_request"},
		"sort unknown":              {url.Values{"sort": {"name"}}, "bad_request"},
		"order unknown":             {url.Values{"order": {"up"}}, "bad_request"},
		"state unknown":             {url.Values{"state": {"READY"}}, "bad_request"},
		"reason unknown":            {url.Values{"revocation_reason": {"unspecified"}}, "bad_request"},
		"time not RFC 3339":         {url.Values{"created_since": {"yesterday"}}, "bad_request"},
		"fqdn not a name":           {url.Values{"fqdn": {"not a name"}}, "bad_request"},
		"zone not a name":           {url.Values{"zone": {"-"}}, "bad_request"},
		"fqdn under a time sort":    {url.Values{"fqdn": {"a.agents.example.test"}, "sort": {"created_at"}}, "bad_request"},
		"fqdn with next":            {url.Values{"fqdn": {"a.agents.example.test"}, "next": {token}}, "bad_request"},
		"next not base64url":        {url.Values{"next": {"%%"}}, "invalid_cursor"},
		"next not a token":          {url.Values{"next": {"not-a-token"}}, "invalid_cursor"},
		"next empty":                {url.Values{"next": {""}}, "invalid_cursor"},
		"next under another sort":   {url.Values{"next": {token}, "sort": {"created_at"}}, "invalid_cursor"},
		"next under another order":  {url.Values{"next": {token}, "order": {"desc"}}, "invalid_cursor"},
		"next under another filter": {url.Values{"next": {token}, "state": {"PENDING"}}, "invalid_cursor"},
		"next with cancelled kept":  {url.Values{"next": {token}, "include_cancelled": {"true"}}, "invalid_cursor"},
	} {
		t.Run(name, func(t *testing.T) {
			resp := list(t, h, tc.query)
			defer resp.Body.Close()
			require.Equal(t, http.StatusBadRequest, resp.StatusCode)
			assert.Equal(t, tc.code, decodeError(t, resp).Error)
		})
	}
	t.Run("the same query with the token is fine", func(t *testing.T) {
		page, _ := decodePage(t, list(t, h, url.Values{"limit": {"200"}, "next": {token}}))
		assert.Equal(t, []string{"b.agents.example.test"}, pageNames(page))
	})
	t.Run("naming the default states is the same query", func(t *testing.T) {
		page, _ := decodePage(t, list(t, h, url.Values{"next": {token}, "state": {"ACTIVE", "PENDING", "VERIFYING", "PROVISIONING"}}))
		assert.Equal(t, []string{"b.agents.example.test"}, pageNames(page))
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
