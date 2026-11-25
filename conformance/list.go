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
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"

	dnsid "github.com/dnsid-ai/dnsid-go"
)

// listPath is the reference API's list route: the registration route, read.
const listPath = registerPath

// maxListPages is how many pages the walk for a registered agent follows
// before it gives up, so a registry that always answers a next_cursor
// fails the scenario rather than running it forever.
const maxListPages = 200

// listItemFields are the members of the SDK's AgentListItem, which every
// entry of a page must carry.
var listItemFields = []string{"id", "domain", "domain_display", "environment", "status", "created_at", "updated_at"}

// registeredSecond registers another managed agent with a fresh key, so
// the registry holds at least two, and keeps the first as the agent the
// scenario plays.
func (w *world) registeredSecond(ctx context.Context) error {
	if w.agent == nil || w.agent.domain == "" {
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

// readList reads one page of the list with the given query.
func (w *world) readList(ctx context.Context, query url.Values) error {
	p := listPath
	if len(query) > 0 {
		p += "?" + query.Encode()
	}
	status, header, raw, err := TargetFrom(ctx).Get(ctx, p)
	return w.sent("GET "+p, status, header, raw, err)
}

// readListWithLimit reads the first page with the given limit, which the
// next page is read with too.
func (w *world) readListWithLimit(ctx context.Context, limit int) error {
	w.limit = limit
	return w.readList(ctx, url.Values{"limit": {strconv.Itoa(limit)}})
}

// readListWithCursor reads a page with a cursor the scenario spells out.
func (w *world) readListWithCursor(ctx context.Context, cursor string) error {
	return w.readList(ctx, url.Values{"cursor": {cursor}})
}

// readNextListPage follows the next_cursor of the last page checked,
// with the same limit.
func (w *world) readNextListPage(ctx context.Context) error {
	if w.cursor == "" {
		return errors.New("no next_cursor to follow: a page with one must be read first")
	}
	query := url.Values{"cursor": {w.cursor}}
	if w.limit > 0 {
		query.Set("limit", strconv.Itoa(w.limit))
	}
	return w.readList(ctx, query)
}

// readListUntilFound walks the list from its first page, following each
// next_cursor, until a page lists the agent the scenario registered or
// the pages run out. Every page is checked as listPage does.
func (w *world) readListUntilFound(ctx context.Context) error {
	w.listed = nil
	cursor := ""
	for page := 1; page <= maxListPages; page++ {
		query := url.Values{}
		if cursor != "" {
			query.Set("cursor", cursor)
		}
		if err := w.readList(ctx, query); err != nil {
			return err
		}
		items, next, err := w.listPage(http.StatusOK)
		if err != nil {
			return err
		}
		for _, item := range items {
			if id, _ := item["id"].(string); id == w.agent.id {
				w.listed = item
				return nil
			}
		}
		if next == "" {
			return fmt.Errorf("the agent %s is on none of the %d pages of %s", w.agent.id, page, listPath)
		}
		cursor = next
	}
	return fmt.Errorf("%s still had a next_cursor after %d pages, where the walk stops", listPath, maxListPages)
}

// listedWith checks the entry readListUntilFound found: the agent's
// domain as registered and the given status.
func (w *world) listedWith(status string) error {
	if w.listed == nil {
		return errors.New("no entry for the agent has been found: the list must be read first")
	}
	if domain, _ := w.listed["domain"].(string); domain != w.agent.domain {
		return fmt.Errorf("the list entry for %s has domain %q, want %q as registered", w.agent.id, domain, w.agent.domain)
	}
	if got := fmt.Sprint(w.listed["status"]); got != status {
		return fmt.Errorf("the list entry for %s has status %q, want %q", w.agent.id, got, status)
	}
	return nil
}

// answersPage checks a page that is not the last: the status, n agents
// and a next_cursor, which it keeps with the agents' ids for the next
// page.
func (w *world) answersPage(want, n int) error {
	items, cursor, err := w.listPage(want)
	if err != nil {
		return err
	}
	if len(items) != n {
		return fmt.Errorf("%s returned %d agents, want %d", w.what, len(items), n)
	}
	if cursor == "" {
		return fmt.Errorf("%s returned no next_cursor, want one since more agents exist", w.what)
	}
	w.cursor = cursor
	w.pageIDs = w.pageIDs[:0]
	for _, item := range items {
		id, _ := item["id"].(string)
		w.pageIDs = append(w.pageIDs, id)
	}
	return nil
}

// answersOtherAgents checks the page a cursor led to: the status, at
// least one agent, and none the previous page listed.
func (w *world) answersOtherAgents(want int) error {
	items, _, err := w.listPage(want)
	if err != nil {
		return err
	}
	if len(items) == 0 {
		return fmt.Errorf("%s returned no agents, want the page the cursor led to", w.what)
	}
	for _, item := range items {
		if id, _ := item["id"].(string); slices.Contains(w.pageIDs, id) {
			return fmt.Errorf("%s returned agent %q again, which the previous page listed", w.what, id)
		}
	}
	return nil
}

// listPage checks the last answer as a page of the list and returns its
// entries and its next_cursor, "" when absent: the status is want, the
// body is JSON with an agents list whose every entry carries the members
// of the SDK's AgentListItem and that dnsid-go decodes, and next_cursor,
// when present, is a non-empty string.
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
	cursor := ""
	if v, present := w.body["next_cursor"]; present {
		if cursor, ok = v.(string); !ok || cursor == "" {
			return nil, "", fmt.Errorf("%s returned a next_cursor that is not a non-empty string", w.what)
		}
	}
	var page dnsid.AgentListResponse
	if err := json.Unmarshal(w.raw, &page); err != nil {
		return nil, "", fmt.Errorf("%s returned a page dnsid-go cannot read: %w", w.what, err)
	}
	return items, cursor, nil
}
