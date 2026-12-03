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
	"strings"
	"time"
)

// listPath is the reference API's list route: the registration route, read.
const listPath = registerPath

// listItemFields are the required members of the contract's Agent
// schema, which every entry of a page must carry, each with the JSON type
// it must have; record's members are the record scenarios' to check.
var listItemFields = map[string]string{
	"fqdn": "string", "fqdn_display": "string", "zone": "string", "stream_id": "string", "state": "string",
	"cancelled": "bool", "last_transition_at": "string", "created_at": "string", "record": "object",
	"dns": "string", "pending_entries": "list",
}

// jsonType is the JSON type of a decoded value, as listItemFields names it.
func jsonType(v any) string {
	switch v.(type) {
	case string:
		return "string"
	case bool:
		return "bool"
	case map[string]any:
		return "object"
	case []any:
		return "list"
	case nil:
		return "null"
	}
	return "number"
}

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
// the same query without fqdn, changed as the scenario spells out.
func (w *world) readNextListPage(ctx context.Context, change string) error {
	if w.next == "" {
		return errors.New("no next_token to follow: a page with one must be read first")
	}
	q := url.Values{}
	for k, v := range w.listQuery {
		q[k] = v
	}
	q.Del("fqdn")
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
// given state, and cancelled when the scenario says so.
func (w *world) listedWith(state, cancelled string) error {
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
	if want := cancelled != ""; row["cancelled"] != want {
		return fmt.Errorf("the list entry for %s has cancelled %v, want %t", w.agent.fqdn, row["cancelled"], want)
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

// pageOrdered checks that the page holds at least two rows and that they
// run in the given order of key, then fqdn, then stream_id.
func (w *world) pageOrdered(key, order string) error {
	items, _, err := w.listPage(http.StatusOK)
	if err != nil {
		return err
	}
	if len(items) < 2 {
		return fmt.Errorf("%s returned %d agents, want at least two to check the order", w.what, len(items))
	}
	compare := func(a, b map[string]any) (int, error) {
		if key != "fqdn" {
			var at [2]time.Time
			for i, item := range []map[string]any{a, b} {
				t, err := time.Parse(time.RFC3339Nano, fmt.Sprint(item[key]))
				if err != nil {
					return 0, fmt.Errorf("%s returned %s %v for %v, not an RFC 3339 time", w.what, key, item[key], item["fqdn"])
				}
				at[i] = t
			}
			if c := at[0].Compare(at[1]); c != 0 {
				return c, nil
			}
		}
		if c := strings.Compare(fmt.Sprint(a["fqdn"]), fmt.Sprint(b["fqdn"])); c != 0 {
			return c, nil
		}
		return strings.Compare(fmt.Sprint(a["stream_id"]), fmt.Sprint(b["stream_id"])), nil
	}
	for i := 1; i < len(items); i++ {
		c, err := compare(items[i-1], items[i])
		if err != nil {
			return err
		}
		if (order == "asc" && c > 0) || (order == "desc" && c < 0) {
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
		w.pageIDs = append(w.pageIDs, rowID(item))
	}
	return nil
}

// answersOtherAgents checks the page a token led to: the status, at
// least one agent and no more than the limit, and none the previous page
// listed.
func (w *world) answersOtherAgents(want int) error {
	items, _, err := w.listPage(want)
	if err != nil {
		return err
	}
	if len(items) == 0 {
		return fmt.Errorf("%s returned no agents, want the page the token led to", w.what)
	}
	if limit, err := strconv.Atoi(w.listQuery.Get("limit")); err == nil && len(items) > limit {
		return fmt.Errorf("%s returned %d agents, more than the limit %d", w.what, len(items), limit)
	}
	for _, item := range items {
		if id := rowID(item); slices.Contains(w.pageIDs, id) {
			return fmt.Errorf("%s returned %s again, which the previous page listed", w.what, id)
		}
	}
	return nil
}

// rowID names a row by its registration: fqdn and stream_id.
func rowID(item map[string]any) string {
	return fmt.Sprintf("%v#%v", item["fqdn"], item["stream_id"])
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
		for field, kind := range listItemFields {
			v, ok := item[field]
			if !ok {
				return nil, "", fmt.Errorf("%s returned agents[%d] with no %s", w.what, i, field)
			}
			if got := jsonType(v); got != kind {
				return nil, "", fmt.Errorf("%s returned agents[%d] with %s a %s, want a %s", w.what, i, field, got, kind)
			}
		}
		if item["zone"] == "" {
			return nil, "", fmt.Errorf("%s returned agents[%d] with an empty zone", w.what, i)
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
