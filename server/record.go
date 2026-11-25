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
	"errors"
	"fmt"
	"net/http"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"

	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/server/generated"
)

// refusal is a refused request on an agent route before the route's own
// answer: the status and the error body, which each route wraps in its
// own response type.
type refusal struct {
	status int
	body   generated.ErrorResponse
}

// recordAgent looks up the agent a record route is for and says whether
// its record can be published: 404 not_found for a name the registry
// does not hold and 409 wrong_state for an agent in a terminal state,
// since a RETIRED or REVOKED agent's record is withdrawn, while an agent
// in PROVISIONING or ACTIVE is published (ADR 0001).
func (s *server) recordAgent(ctx context.Context, fqdn string) (*registry.Agent, *refusal, error) {
	if s.deps.Registry == nil {
		return nil, nil, errNoRegistry
	}
	agent, err := s.deps.Registry.Get(ctx, fqdn)
	switch {
	case err == nil:
	case errors.Is(err, registry.ErrAgentNotFound), errors.Is(err, registry.ErrInvalidDomain):
		return nil, &refusal{http.StatusNotFound, generated.ErrorResponse(s.noAgent(fqdn))}, nil
	default:
		return nil, nil, err
	}
	if agent.State == dnsidlog.AgentStateRetired || agent.State == dnsidlog.AgentStateRevoked {
		return nil, &refusal{http.StatusConflict, s.codes.body(keyWrongState,
			fmt.Sprintf("the agent is %s and its record is withdrawn", agent.State))}, nil
	}
	return agent, nil, nil
}

// GetIdentityRecord answers POST /api/v1/agent/{fqdn}/record with the
// agent's record as the entity key signs it: the canonical content, the
// entity key's kid as signingKid and the record's tags. The body must
// name that kid, since the registry signs with nothing else, and there
// is no expiresAt, since this registry's records do not expire.
func (s *server) GetIdentityRecord(ctx context.Context, req generated.GetIdentityRecordRequestObject) (generated.GetIdentityRecordResponseObject, error) {
	agent, refused, err := s.recordAgent(ctx, req.Fqdn)
	if err != nil {
		return nil, err
	}
	if refused != nil {
		switch refused.status {
		case http.StatusNotFound:
			return generated.GetIdentityRecord404JSONResponse{NotFoundJSONResponse: generated.NotFoundJSONResponse(refused.body)}, nil
		default:
			return generated.GetIdentityRecord409JSONResponse{WrongStateJSONResponse: generated.WrongStateJSONResponse(refused.body)}, nil
		}
	}
	kid := s.deps.Registry.SigningKID()
	switch req.Body.SigningKid {
	case kid:
	case "":
		return generated.GetIdentityRecorddefaultJSONResponse{StatusCode: http.StatusUnprocessableEntity, Body: s.codes.body(
			keySigningKidEmpty, "signingKid is required: the kid of the entity key, which the entity key document serves")}, nil
	default:
		return generated.GetIdentityRecorddefaultJSONResponse{StatusCode: http.StatusUnprocessableEntity, Body: s.codes.body(
			keySigningKidMismatch, fmt.Sprintf("the registry signs with the entity key %s, not %s", kid, req.Body.SigningKid))}, nil
	}
	rec := s.deps.Registry.Record(agent)
	return generated.GetIdentityRecord200JSONResponse{
		Fqdn:             agent.FQDN,
		CanonicalContent: string(rec.CanonicalContent()),
		SigningKid:       kid,
		Tags:             dnsid.Tags(rec),
	}, nil
}
