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
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"

	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/server/generated"
)

// defaultListLimit is the page size when the request names none, as the
// document says.
const defaultListLimit = 50

// notEnded is the list's states when the request names none.
var notEnded = []dnsidlog.AgentState{dnsidlog.AgentStatePending, dnsidlog.AgentStateProvisioning, dnsidlog.AgentStateVerifying, dnsidlog.AgentStateActive}

// ListAgents answers GET /v2/agent with one page of the registrations the
// query matches. It asks the registry for one row more than the page
// holds, so next_token appears only when a next page exists.
func (s *server) ListAgents(ctx context.Context, req generated.ListAgentsRequestObject) (generated.ListAgentsResponseObject, error) {
	if s.deps.Registry == nil {
		return nil, errNoRegistry
	}
	q, err := listQuery(req.Params)
	if err != nil {
		return generated.ListAgents400JSONResponse{BadRequestJSONResponse: generated.BadRequestJSONResponse(s.codes.body(keyBadRequest, err.Error()))}, nil
	}
	hash := queryHash(q)
	if req.Params.Next != nil {
		if q.After, err = decodeNext(*req.Params.Next, hash); err != nil {
			return generated.ListAgents400JSONResponse{BadRequestJSONResponse: generated.BadRequestJSONResponse(s.codes.body(
				keyInvalidCursor, "next is not a token this registry issued for this sort, order and filters; start from the first page",
			))}, nil
		}
	}
	limit := defaultListLimit
	if req.Params.Limit != nil {
		limit = *req.Params.Limit
	}
	q.Limit = limit + 1
	agents, err := s.deps.Registry.List(ctx, q)
	if err != nil {
		return nil, err
	}
	page := generated.AgentListResponse{Agents: make([]generated.Agent, 0, min(len(agents), limit))}
	for _, agent := range agents[:min(len(agents), limit)] {
		page.Agents = append(page.Agents, s.agent(agent))
	}
	if len(agents) > limit {
		next := encodeNext(agents[limit-1].Agent.Position(q.Sort), hash)
		page.NextToken = &next
	}
	return generated.ListAgents200JSONResponse(page), nil
}

// listQuery is the registry query the parameters ask for, defaults
// applied, without its position past a token or its limit. It returns an
// error, worded for the client, for what the validator cannot check.
func listQuery(p generated.ListAgentsParams) (registry.ListQuery, error) {
	var q registry.ListQuery
	if p.Sort != nil {
		switch *p.Sort {
		case generated.ListAgentsParamsSortCreatedAt:
			q.Sort = registry.ListByCreatedAt
		case generated.ListAgentsParamsSortLastTransitionAt:
			q.Sort = registry.ListByLastTransitionAt
		}
	}
	q.Descending = p.Order != nil && *p.Order == generated.ListAgentsParamsOrderDesc
	if p.Fqdn != nil {
		if q.Sort != registry.ListByFQDN {
			return q, errors.New("fqdn is a position in name order and applies only with sort=fqdn")
		}
		if p.Next != nil {
			return q, errors.New("fqdn starts the first page; a next page takes next alone")
		}
		name, err := dnsid.NormalizeFQDN(*p.Fqdn)
		if err != nil {
			return q, fmt.Errorf("fqdn %q is not a DNS name", *p.Fqdn)
		}
		q.From = name
	}
	if p.Zone != nil {
		zone, err := dnsid.NormalizeFQDN(*p.Zone)
		if err != nil {
			return q, fmt.Errorf("zone %q is not a DNS name", *p.Zone)
		}
		q.Zone = zone
	}
	if p.RevocationReason != nil {
		q.RevocationReason = string(*p.RevocationReason)
	}
	switch {
	case p.State != nil && len(*p.State) > 0:
		for _, state := range *p.State {
			q.States = append(q.States, dnsidlog.AgentState(state))
		}
		slices.Sort(q.States)
		q.States = slices.Compact(q.States)
	case q.RevocationReason != "":
		q.States = []dnsidlog.AgentState{dnsidlog.AgentStateRevoked}
	default:
		q.States = notEnded
	}
	q.ExcludeCancelled = p.IncludeCancelled == nil || !*p.IncludeCancelled
	for _, bound := range []struct {
		from *time.Time
		to   *time.Time
	}{
		{p.CreatedSince, &q.CreatedSince},
		{p.CreatedBefore, &q.CreatedBefore},
		{p.TransitionedSince, &q.TransitionedSince},
		{p.TransitionedBefore, &q.TransitionedBefore},
	} {
		if bound.from != nil {
			*bound.to = bound.from.UTC()
		}
	}
	return q, nil
}

// queryHash names q's sort, order and filters, the part a token is bound
// to; the position and the limit are left out.
func queryHash(q registry.ListQuery) string {
	ns := func(t time.Time) int64 {
		if t.IsZero() {
			return 0
		}
		return t.UnixNano()
	}
	states := make([]string, len(q.States))
	for i, state := range q.States {
		states[i] = string(state)
	}
	slices.Sort(states)
	text := fmt.Sprintf("%d|%t|%s|%t|%d|%d|%d|%d|%s|%s", q.Sort, q.Descending, strings.Join(states, ","), q.ExcludeCancelled,
		ns(q.CreatedSince), ns(q.CreatedBefore), ns(q.TransitionedSince), ns(q.TransitionedBefore), q.Zone, q.RevocationReason)
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:16])
}

// token is a next_token's content: the last row's position and the hash
// of the query it was issued for.
type token struct {
	At     int64  `json:"k,omitempty"`
	FQDN   string `json:"f"`
	Stream string `json:"i"`
	Query  string `json:"q"`
}

// encodeNext is the token for the page after p under the query hashed as
// hash: JSON as base64url text without padding, opaque to the client.
func encodeNext(p registry.ListPosition, hash string) string {
	t := token{FQDN: p.FQDN, Stream: p.StreamID, Query: hash}
	if !p.At.IsZero() {
		t.At = p.At.UnixNano()
	}
	raw, _ := json.Marshal(t)
	return base64.RawURLEncoding.EncodeToString(raw)
}

// decodeNext returns the position a token holds. It returns an error for
// text that is not a token, or one issued for a query other than hash.
func decodeNext(next, hash string) (*registry.ListPosition, error) {
	raw, err := base64.RawURLEncoding.DecodeString(next)
	if err != nil {
		return nil, fmt.Errorf("next %q is not base64url: %w", next, err)
	}
	var t token
	if err := json.Unmarshal(raw, &t); err != nil {
		return nil, fmt.Errorf("next %q is not a token: %w", next, err)
	}
	if t.Query != hash {
		return nil, fmt.Errorf("next %q was issued for another query", next)
	}
	p := &registry.ListPosition{FQDN: t.FQDN, StreamID: t.Stream}
	if t.At != 0 {
		p.At = time.Unix(0, t.At).UTC()
	}
	return p, nil
}
