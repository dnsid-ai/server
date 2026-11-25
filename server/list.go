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
	"encoding/base64"
	"fmt"

	dnsid "github.com/dnsid-ai/dnsid-go"

	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/server/generated"
)

// defaultListLimit is the page size when the request names none, as the
// document says.
const defaultListLimit = 50

// ListAgents answers GET /api/v1/agent with one page of agents in FQDN
// order, applying the default limit the document names. The cursor is the
// last agent's FQDN, encoded, and the handler asks the store for one agent
// more than the page holds, so next_cursor appears only when a next page
// exists.
func (s *server) ListAgents(ctx context.Context, req generated.ListAgentsRequestObject) (generated.ListAgentsResponseObject, error) {
	if s.deps.Registry == nil {
		return nil, errNoRegistry
	}
	limit := defaultListLimit
	if req.Params.Limit != nil {
		limit = *req.Params.Limit
	}
	after := ""
	if req.Params.Cursor != nil {
		var err error
		if after, err = decodeCursor(*req.Params.Cursor); err != nil {
			return generated.ListAgents400JSONResponse{BadRequestJSONResponse: generated.BadRequestJSONResponse(s.codes.body(
				keyInvalidCursor, "the cursor is not one this registry issued; start from the first page",
			))}, nil
		}
	}
	agents, err := s.deps.Registry.List(ctx, after, limit+1)
	if err != nil {
		return nil, err
	}
	page := generated.AgentListResponse{Agents: make([]generated.Agent, 0, min(len(agents), limit))}
	for _, agent := range agents[:min(len(agents), limit)] {
		page.Agents = append(page.Agents, listItem(agent))
	}
	if len(agents) > limit {
		cursor := encodeCursor(agents[limit-1].Agent.FQDN)
		page.NextCursor = &cursor
	}
	return generated.ListAgents200JSONResponse(page), nil
}

// listItem is the agent in the contract's Agent shape: the fields the
// status route reports that the SDK's AgentListItem carries.
func listItem(status *registry.AgentStatus) generated.Agent {
	agent := status.Agent
	return generated.Agent{
		Id:            agent.FQDN,
		Domain:        agent.FQDN,
		DomainDisplay: displayName(agent.FQDN),
		Environment:   "",
		Status:        agentRegistryStatus(status),
		CreatedAt:     agent.CreatedAt,
		UpdatedAt:     agent.LastTransitionAt,
	}
}

// encodeCursor is the cursor for the page after the agent named fqdn:
// the name as base64url text without padding, opaque to the client.
func encodeCursor(fqdn string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(fqdn))
}

// decodeCursor returns the name a cursor encodes. It returns an error
// for text that is not base64url or that does not decode to a normalised
// DNS name, which no cursor this server issued can be.
func decodeCursor(cursor string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return "", fmt.Errorf("cursor %q is not base64url: %w", cursor, err)
	}
	name, err := dnsid.NormalizeFQDN(string(raw))
	if err != nil || name != string(raw) {
		return "", fmt.Errorf("cursor %q does not name an agent", cursor)
	}
	return name, nil
}
