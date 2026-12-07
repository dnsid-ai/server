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
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"slices"
	"strconv"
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

// maxListLimit is the largest page the document allows.
const maxListLimit = 200

// listPageBytes is the most a page's agents take: dnsid-go reads at most
// 1 MiB of an answer, and 1 KiB of that holds the envelope and next_token.
const listPageBytes = 1<<20 - 1<<10

// earliest and latest are the times a nanosecond count can hold; a time
// bound past them is clamped, so it still matches every stored row.
var (
	earliest = time.Unix(0, math.MinInt64).UTC()
	latest   = time.Unix(0, math.MaxInt64).UTC()
)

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
		return generated.ListAgents400JSONResponse{BadRequestJSONResponse: generated.BadRequestJSONResponse(apiError(codeBadRequest, err.Error()))}, nil
	}
	limit := defaultListLimit
	if req.Params.Limit != nil {
		limit = *req.Params.Limit
	}
	if limit < 1 || limit > maxListLimit {
		return generated.ListAgents400JSONResponse{BadRequestJSONResponse: generated.BadRequestJSONResponse(apiError(
			codeBadRequest, fmt.Sprintf("limit %d is not between 1 and %d", limit, maxListLimit),
		))}, nil
	}
	hash := queryHash(q)
	if req.Params.Next != nil {
		if q.After, err = decodeNext(*req.Params.Next, hash, q.Sort); err != nil {
			return generated.ListAgents400JSONResponse{BadRequestJSONResponse: generated.BadRequestJSONResponse(apiError(
				codeInvalidCursor, "next is not a token, or was issued for another sort, order or filters; send the same query without fqdn, or start from the first page",
			))}, nil
		}
	}
	q.Limit = limit + 1
	agents, err := s.deps.Registry.List(ctx, q)
	if err != nil {
		return nil, err
	}
	rows := make([]generated.Agent, 0, min(len(agents), limit))
	for _, agent := range agents[:min(len(agents), limit)] {
		rows = append(rows, s.agent(agent))
	}
	page := generated.AgentListResponse{Agents: rows[:fitPage(rows, listPageBytes)]}
	if n := len(page.Agents); len(agents) > n {
		next := encodeNext(agents[n-1].Agent.Position(q.Sort), q.Sort, hash)
		page.NextToken = &next
	}
	return agentPage(page), nil
}

// fitPage returns how many of rows a page holds: the longest run from the
// first whose encodings take at most budget bytes, and never fewer than one.
func fitPage(rows []generated.Agent, budget int) int {
	size := 0
	for i, row := range rows {
		var buf bytes.Buffer
		_ = unescaped(&buf).Encode(row)
		if size += buf.Len(); i > 0 && size > budget {
			return i
		}
	}
	return len(rows)
}

// unescaped is an encoder that writes &, < and > as they are rather than
// escaped for HTML, so a character of a capabilities_url costs a page one byte.
func unescaped(w io.Writer) *json.Encoder {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc
}

// agentPage is the list's 200, encoded the way fitPage measured it.
type agentPage generated.AgentListResponse

func (p agentPage) VisitListAgentsResponse(w http.ResponseWriter) error {
	var buf bytes.Buffer
	if err := unescaped(&buf).Encode(generated.AgentListResponse(p)); err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, err := buf.WriteTo(w)
	return err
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
			return q, errors.New("fqdn starts the first page; a next page sends the same query without fqdn")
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
			*bound.to = clamp(*bound.from)
		}
	}
	return q, nil
}

// clamp is t in UTC, moved into the range a nanosecond count can hold.
func clamp(t time.Time) time.Time {
	switch {
	case t.Before(earliest):
		return earliest
	case t.After(latest):
		return latest
	}
	return t.UTC()
}

// queryHash names q's sort, order and filters, the part a token is bound
// to; the position and the limit are left out.
func queryHash(q registry.ListQuery) string {
	ns := func(t time.Time) string {
		if t.IsZero() {
			return "-"
		}
		return strconv.FormatInt(t.UnixNano(), 10)
	}
	states := make([]string, len(q.States))
	for i, state := range q.States {
		states[i] = string(state)
	}
	slices.Sort(states)
	text := fmt.Sprintf("%d|%t|%s|%s|%s|%s|%s|%s|%s", q.Sort, q.Descending, strings.Join(states, ","),
		ns(q.CreatedSince), ns(q.CreatedBefore), ns(q.TransitionedSince), ns(q.TransitionedBefore), q.Zone, q.RevocationReason)
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:16])
}

// token is a next_token's content: the last row's position and the hash
// of the query it was issued for. At is present under a time sort only.
type token struct {
	At     *int64 `json:"k,omitempty"`
	FQDN   string `json:"f"`
	Stream string `json:"i"`
	Query  string `json:"q"`
}

// encodeNext is the token for the page after p under the query hashed as
// hash: JSON as base64url text without padding, opaque to the client.
func encodeNext(p registry.ListPosition, sort registry.ListSort, hash string) string {
	t := token{FQDN: p.FQDN, Stream: p.StreamID, Query: hash}
	if sort != registry.ListByFQDN {
		at := p.At.UnixNano()
		t.At = &at
	}
	raw, _ := json.Marshal(t)
	return base64.RawURLEncoding.EncodeToString(raw)
}

// decodeNext returns the position a token holds. It returns an error for
// text that is not a token, or one issued for a query other than hash, or
// one without a whole position under sort.
func decodeNext(next, hash string, sort registry.ListSort) (*registry.ListPosition, error) {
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
	if t.FQDN == "" || (t.At != nil) != (sort != registry.ListByFQDN) {
		return nil, fmt.Errorf("next %q does not hold a position", next)
	}
	p := &registry.ListPosition{FQDN: t.FQDN, StreamID: t.Stream}
	if t.At != nil {
		p.At = time.Unix(0, *t.At).UTC()
	}
	return p, nil
}
