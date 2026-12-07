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
	"encoding/base64"
	"encoding/json"
	"fmt"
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
// as a list and not null, with no next_token.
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
	t.Run("a walk from fqdn drops it on the next page", func(t *testing.T) {
		page, _ := decodePage(t, list(t, h, url.Values{"fqdn": {"b"}, "limit": {"1"}}))
		require.NotNil(t, page.NextToken)
		next, _ := decodePage(t, list(t, h, url.Values{"next": {*page.NextToken}, "limit": {"1"}}))
		assert.Equal(t, []string{"xn--bcher-kva.agents.example.test"}, pageNames(next))
	})
	t.Run("fqdn descending starts at the name or the one before", func(t *testing.T) {
		page, _ := decodePage(t, list(t, h, url.Values{"fqdn": {"b"}, "order": {"desc"}}))
		assert.Equal(t, []string{"a.agents.example.test"}, pageNames(page))
		page, _ = decodePage(t, list(t, h, url.Values{"fqdn": {"c.agents.example.test"}, "order": {"desc"}}))
		assert.Equal(t, []string{"c.agents.example.test", "a.agents.example.test"}, pageNames(page))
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

// TestListAgentsDefaultLimit: with no limit a page holds 50 agents.
func TestListAgentsDefaultLimit(t *testing.T) {
	r, store := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: anonymous, Registry: r})
	for i := range defaultListLimit + 1 {
		require.NoError(t, store.CreateAgent(t.Context(), registry.NewAgent(fmt.Sprintf("a%02d.agents.example.test", i), t0)))
	}
	page, _ := decodePage(t, list(t, h, nil))
	assert.Len(t, page.Agents, defaultListLimit)
	assert.NotNil(t, page.NextToken)
}

// listAgents stores, by name, an agent per state the list tells apart,
// created a second apart in name order and moved in reverse order.
//
//	a  PROVISIONING                      created t0+0s  at t0+9s
//	b  ACTIVE                            created t0+1s  at t0+8s  zone other.test
//	c  REVOKED keyCompromise             created t0+2s  at t0+7s
//	d  REVOKED cessationOfOperation      created t0+3s  at t0+6s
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
		"default: not ended":         {nil, []string{"a", "b"}},
		"REVOKED":                    {url.Values{"state": {"REVOKED"}}, []string{"c", "d"}},
		"two states":                 {url.Values{"state": {"RETIRED", "ACTIVE", "RETIRED"}}, []string{"b", "e"}},
		"reason alone means REVOKED": {url.Values{"revocation_reason": {"keyCompromise"}}, []string{"c"}},
		"another reason":             {url.Values{"revocation_reason": {"cessationOfOperation"}}, []string{"d"}},
		"reason with another state":  {url.Values{"revocation_reason": {"keyCompromise"}, "state": {"ACTIVE"}}, nil},
		"zone":                       {url.Values{"zone": {"Other.Test."}}, []string{"b"}},
		"created since":              {url.Values{"created_since": {at(1)}, "state": {"ACTIVE", "REVOKED", "RETIRED"}}, []string{"b", "c", "d", "e"}},
		"created before":             {url.Values{"created_before": {at(1)}}, []string{"a"}},
		"transitioned since":         {url.Values{"transitioned_since": {at(9)}}, []string{"a"}},
		"transitioned before":        {url.Values{"transitioned_before": {at(9)}}, []string{"b"}},
		"before the year 9999":       {url.Values{"created_before": {"9999-12-31T23:59:59Z"}}, []string{"a", "b"}},
		"before 2300":                {url.Values{"created_before": {"2300-01-01T00:00:00Z"}}, []string{"a", "b"}},
		"since 1600":                 {url.Values{"created_since": {"1600-01-01T00:00:00Z"}}, []string{"a", "b"}},
		"before the year 1":          {url.Values{"created_before": {"0001-01-01T00:00:00Z"}}, nil},
		"since the year 9999":        {url.Values{"transitioned_since": {"9999-01-01T00:00:00Z"}}, nil},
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
	all := url.Values{"state": {"PROVISIONING", "ACTIVE", "REVOKED", "RETIRED"}}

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

	t.Run("a reused name is walked a registration at a time", func(t *testing.T) {
		at := t0.Add(time.Minute)
		for _, f := range []struct {
			stream string
			state  dnsidlog.AgentState
		}{{"r-1", dnsidlog.AgentStateRetired}, {"r-2", dnsidlog.AgentStateActive}} {
			a := registry.NewAgent("r.agents.example.test", at)
			a.StreamID, a.State = f.stream, f.state
			require.NoError(t, store.CreateAgent(t.Context(), a))
		}
		for _, sort := range []string{"fqdn", "created_at", "last_transition_at"} {
			for order, want := range map[string][]string{"asc": {"r-1", "r-2"}, "desc": {"r-2", "r-1"}} {
				query := url.Values{"sort": {sort}, "order": {order}, "limit": {"1"}, "state": {"ACTIVE", "RETIRED"}, "created_since": {at.Format(time.RFC3339)}}
				var got []string
				for range 5 {
					page, _ := decodePage(t, list(t, h, query))
					for _, a := range page.Agents {
						got = append(got, a.StreamId)
					}
					if page.NextToken == nil {
						break
					}
					query.Set("next", *page.NextToken)
				}
				assert.Equal(t, want, got, sort+" "+order)
			}
		}
	})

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
	created := create(t, h, `{"fqdn":"abababababababab.agents.example.test","display_name":"Alice's agent","public_key":`+string(publicJWK(t))+`}`)
	require.Equal(t, http.StatusCreated, created.StatusCode)
	var answer map[string]any
	require.NoError(t, json.NewDecoder(created.Body).Decode(&answer))
	created.Body.Close()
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
	assert.Equal(t, "agents.example.test", item.Zone)
	assert.Equal(t, item.Zone, answer["zone"], "the registration answer carries the zone too")

	// last_transition_at follows a transition, created_at does not.
	t1 := t0.Add(time.Minute)
	agent, err := store.GetAgent(t.Context(), fqdn)
	require.NoError(t, err)
	require.NoError(t, agent.Revoke("keyCompromise", t1))
	require.NoError(t, store.UpdateAgent(t.Context(), agent))
	page, _ = decodePage(t, list(t, h, nil))
	assert.Empty(t, page.Agents, "an ended agent is left out by default")
	page, _ = decodePage(t, list(t, h, url.Values{"state": {"REVOKED"}}))
	require.Len(t, page.Agents, 1)
	assert.Equal(t, generated.AgentStateREVOKED, page.Agents[0].State)
	assert.WithinDuration(t, t0, page.Agents[0].CreatedAt, 0)
	assert.WithinDuration(t, t1, page.Agents[0].LastTransitionAt, 0)
}

// TestListAgentsUnescaped: the list writes &, < and > as they are, so a
// capabilities_url costs a page one byte a character.
func TestListAgentsUnescaped(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "example.test")
	h := New(Deps{Authenticator: anonymous, Registry: r})
	const cu = "https://alice.example.test/caps?a=<1>&b=2"
	created := create(t, h, `{"fqdn":"abababababababab.agents.example.test","public_key":`+string(publicJWK(t))+`,"capabilities_url":"`+cu+`"}`)
	created.Body.Close()
	require.Equal(t, http.StatusCreated, created.StatusCode)
	resp := list(t, h, nil)
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"cu":"`+cu+`"`)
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
		"include_cancelled":         {url.Values{"include_cancelled": {"true"}}, "bad_request"},
		"next with a zone":          {url.Values{"next": {token}, "zone": {"agents.example.test"}}, "invalid_cursor"},
		"next with a reason":        {url.Values{"next": {token}, "revocation_reason": {"keyCompromise"}}, "invalid_cursor"},
		"next created since":        {url.Values{"next": {token}, "created_since": {"2026-01-01T00:00:00Z"}}, "invalid_cursor"},
		"next created before":       {url.Values{"next": {token}, "created_before": {"2026-01-01T00:00:00Z"}}, "invalid_cursor"},
		"next transitioned since":   {url.Values{"next": {token}, "transitioned_since": {"2026-01-01T00:00:00Z"}}, "invalid_cursor"},
		"next transitioned before":  {url.Values{"next": {token}, "transitioned_before": {"2026-01-01T00:00:00Z"}}, "invalid_cursor"},
		"next bounded at the epoch": {url.Values{"next": {token}, "created_before": {"1970-01-01T00:00:00Z"}}, "invalid_cursor"},
		"next without a position":   {url.Values{"next": {rawToken(t, `{"q":"`+hashOf(t, url.Values{})+`"}`)}}, "invalid_cursor"},
		"next with a time by name":  {url.Values{"next": {rawToken(t, `{"k":1,"f":"a","i":"","q":"`+hashOf(t, url.Values{})+`"}`)}}, "invalid_cursor"},
		"next without its time":     {url.Values{"next": {rawToken(t, `{"f":"a","i":"","q":"`+hashOf(t, url.Values{"sort": {"created_at"}})+`"}`)}, "sort": {"created_at"}}, "invalid_cursor"},
		"limit with a leading zero": {url.Values{"limit": {"0310"}}, "bad_request"},
		"an old cursor":             {url.Values{"cursor": {"abc"}}, "bad_request"},
		"an old from":               {url.Values{"from": {"a.agents.example.test"}}, "bad_request"},
		"a misspelt filter":         {url.Values{"states": {"REVOKED"}}, "bad_request"},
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
	t.Run("the same instant in another offset is the same query", func(t *testing.T) {
		bound := url.Values{"limit": {"1"}, "created_before": {"2027-01-01T00:00:00Z"}}
		first, _ := decodePage(t, list(t, h, bound))
		require.NotNil(t, first.NextToken)
		page, _ := decodePage(t, list(t, h, url.Values{"next": {*first.NextToken}, "created_before": {"2027-01-01T02:00:00+02:00"}}))
		assert.Equal(t, []string{"b.agents.example.test"}, pageNames(page))
	})
	t.Run("a reason with REVOKED named is the same query", func(t *testing.T) {
		next := rawToken(t, `{"f":"a","i":"","q":"`+hashOf(t, url.Values{"revocation_reason": {"keyCompromise"}})+`"}`)
		resp := list(t, h, url.Values{"next": {next}, "state": {"REVOKED"}, "revocation_reason": {"keyCompromise"}})
		resp.Body.Close()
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

// rawToken is text as a next token, for a token the server did not make.
func rawToken(t *testing.T, text string) string {
	t.Helper()
	return base64.RawURLEncoding.EncodeToString([]byte(text))
}

// hashOf is the hash a token binds for the list query in values.
func hashOf(t *testing.T, values url.Values) string {
	t.Helper()
	var params generated.ListAgentsParams
	if v := values.Get("sort"); v != "" {
		sort := generated.ListAgentsParamsSort(v)
		params.Sort = &sort
	}
	if v := values.Get("revocation_reason"); v != "" {
		reason := generated.RevocationReason(v)
		params.RevocationReason = &reason
	}
	q, err := listQuery(params)
	require.NoError(t, err)
	return queryHash(q)
}

// TestListAgentsWithSDK pages through the list with dnsid-go's client,
// the way the CLI's agent list does, and sees every agent once. It is the
// legacy /api/v1 client's shape and changes when the test is unskipped.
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
