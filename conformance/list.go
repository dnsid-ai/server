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

package conformance

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"
)

// listPath is the reference API's list route: the registration route, read.
const listPath = registerPath

// listItemFields are the required members of the contract's Agent
// schema, which every entry of a page must carry.
var listItemFields = []string{"fqdn", "fqdn_display", "zone", "stream_id", "state", "cancelled", "last_transition_at", "created_at", "record"}

// registeredSecond registers another managed agent with a fresh key, so
// the registry holds at least two, and keeps the first as the agent the
// scenario plays.
func (w *world) registeredSecond(ctx context.Context) error {
	if w.agent == nil || w.agent.fqdn == "" {
		return errors.New("no agent is registered yet to register a second beside")
	}
	first := w.agent
	if err := w.freshKey(); err != nil {
		return err
	}
	if err := w.registered(ctx); err != nil {
		return err
	}
	w.agent = first
	return nil
}

// readList reads one page of the list with the given query, which the
// next page is read with too.
func (w *world) readList(ctx context.Context, query url.Values) error {
	w.listQuery = query
	p := listPath
	if len(query) > 0 {
		p += "?" + query.Encode()
	}
	status, header, raw, err := TargetFrom(ctx).Get(ctx, p)
	return w.sent("GET "+p, status, header, raw, err)
}

// readListWithLimit reads the first page with the given limit.
func (w *world) readListWithLimit(ctx context.Context, limit int) error {
	return w.readList(ctx, url.Values{"limit": {strconv.Itoa(limit)}})
}

// readListWithQuery reads a page with a query the scenario spells out.
func (w *world) readListWithQuery(ctx context.Context, query string) error {
	q, err := url.ParseQuery(query)
	if err != nil {
		return fmt.Errorf("the scenario's query %q: %w", query, err)
	}
	return w.readList(ctx, q)
}

// readListFromAgent reads one row from the agent's name, with any more
// query the scenario spells out.
func (w *world) readListFromAgent(ctx context.Context, more string) error {
	if w.agent == nil || w.agent.fqdn == "" {
		return errors.New("no agent is registered yet to list")
	}
	q, err := url.ParseQuery(more)
	if err != nil {
		return fmt.Errorf("the scenario's query %q: %w", more, err)
	}
	q.Set("fqdn", w.agent.fqdn)
	q.Set("limit", "1")
	return w.readList(ctx, q)
}

// readNextListPage follows the next_token of the last page checked with
// the same query, changed as the scenario spells out.
func (w *world) readNextListPage(ctx context.Context, change string) error {
	if w.next == "" {
		return errors.New("no next_token to follow: a page with one must be read first")
	}
	q := url.Values{}
	for k, v := range w.listQuery {
		q[k] = v
	}
	more, err := url.ParseQuery(change)
	if err != nil {
		return fmt.Errorf("the scenario's query %q: %w", change, err)
	}
	for k, v := range more {
		q[k] = v
	}
	q.Set("next", w.next)
	return w.readList(ctx, q)
}

// listedRow is the page's row for the agent's registration, nil when the
// page has none, after checking the page as listPage does.
func (w *world) listedRow() (map[string]any, error) {
	items, _, err := w.listPage(http.StatusOK)
	if err != nil {
		return nil, err
	}
	for _, item := range items {
		fqdn, _ := item["fqdn"].(string)
		stream, _ := item["stream_id"].(string)
		if fqdn == w.agent.fqdn && stream == w.agent.streamID {
			return item, nil
		}
	}
	return nil, nil
}

// listedWith checks that the page lists the agent's registration with the
// given state.
func (w *world) listedWith(state string) error {
	row, err := w.listedRow()
	if err != nil {
		return err
	}
	if row == nil {
		return fmt.Errorf("%s does not list %s with stream_id %q", w.what, w.agent.fqdn, w.agent.streamID)
	}
	if got := fmt.Sprint(row["state"]); got != state {
		return fmt.Errorf("the list entry for %s has state %q, want %q", w.agent.fqdn, got, state)
	}
	return nil
}

// notListed checks that the page does not list the agent's registration.
func (w *world) notListed() error {
	row, err := w.listedRow()
	if err != nil {
		return err
	}
	if row != nil {
		return fmt.Errorf("%s lists %s with state %v, want it left out", w.what, w.agent.fqdn, row["state"])
	}
	return nil
}

// pageOrdered checks that the page's rows run in the given order of key,
// then fqdn, then stream_id.
func (w *world) pageOrdered(key, order string) error {
	items, _, err := w.listPage(http.StatusOK)
	if err != nil {
		return err
	}
	rank := func(item map[string]any) (string, error) {
		fqdn, _ := item["fqdn"].(string)
		stream, _ := item["stream_id"].(string)
		if key == "fqdn" {
			return fqdn + "\x00" + stream, nil
		}
		at, err := time.Parse(time.RFC3339, fmt.Sprint(item[key]))
		if err != nil {
			return "", fmt.Errorf("%s returned %s %v for %s, not an RFC 3339 time", w.what, key, item[key], fqdn)
		}
		return fmt.Sprintf("%020d\x00%s\x00%s", at.Unix(), fqdn, stream), nil
	}
	for i := 1; i < len(items); i++ {
		prev, err := rank(items[i-1])
		if err != nil {
			return err
		}
		this, err := rank(items[i])
		if err != nil {
			return err
		}
		if (order == "asc" && prev > this) || (order == "desc" && prev < this) {
			return fmt.Errorf("%s returned %v before %v, out of %s %s order", w.what, items[i-1]["fqdn"], items[i]["fqdn"], key, order)
		}
	}
	return nil
}

// answersPage checks a page that is not the last: the status, n agents
// and a next_token, which it keeps with the agents' names for the next
// page.
func (w *world) answersPage(want, n int) error {
	items, next, err := w.listPage(want)
	if err != nil {
		return err
	}
	if len(items) != n {
		return fmt.Errorf("%s returned %d agents, want %d", w.what, len(items), n)
	}
	if next == "" {
		return fmt.Errorf("%s returned no next_token, want one since more agents exist", w.what)
	}
	w.next = next
	w.pageIDs = w.pageIDs[:0]
	for _, item := range items {
		fqdn, _ := item["fqdn"].(string)
		w.pageIDs = append(w.pageIDs, fqdn)
	}
	return nil
}

// answersOtherAgents checks the page a token led to: the status, at
// least one agent, and none the previous page listed.
func (w *world) answersOtherAgents(want int) error {
	items, _, err := w.listPage(want)
	if err != nil {
		return err
	}
	if len(items) == 0 {
		return fmt.Errorf("%s returned no agents, want the page the token led to", w.what)
	}
	for _, item := range items {
		if fqdn, _ := item["fqdn"].(string); slices.Contains(w.pageIDs, fqdn) {
			return fmt.Errorf("%s returned agent %q again, which the previous page listed", w.what, fqdn)
		}
	}
	return nil
}

// listPage checks the last answer as a page of the list and returns its
// entries and its next_token, "" when absent: the status is want, the
// body is JSON with an agents list whose every entry carries the members
// of the contract's Agent schema, and next_token, when present, is a
// non-empty string.
func (w *world) listPage(want int) ([]map[string]any, string, error) {
	if err := w.answers(want); err != nil {
		return nil, "", err
	}
	if w.bodyErr != nil {
		return nil, "", fmt.Errorf("%s body is not the expected JSON: %w", w.what, w.bodyErr)
	}
	raw, ok := w.body["agents"]
	if !ok {
		return nil, "", fmt.Errorf("%s returned no agents list", w.what)
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, "", fmt.Errorf("%s returned agents that is not a list", w.what)
	}
	items := make([]map[string]any, 0, len(list))
	for i, v := range list {
		item, ok := v.(map[string]any)
		if !ok {
			return nil, "", fmt.Errorf("%s returned agents[%d] that is not an object", w.what, i)
		}
		for _, field := range listItemFields {
			if _, ok := item[field]; !ok {
				return nil, "", fmt.Errorf("%s returned agents[%d] with no %s", w.what, i, field)
			}
		}
		items = append(items, item)
	}
	next := ""
	if v, present := w.body["next_token"]; present {
		if next, ok = v.(string); !ok || next == "" {
			return nil, "", fmt.Errorf("%s returned a next_token that is not a non-empty string", w.what)
		}
	}
	return items, next, nil
}
