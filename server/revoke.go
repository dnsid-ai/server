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

	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/server/generated"
)

// RevokeAgent answers POST /v2/agent/{fqdn}/revoke with 200 and the
// agent; the same reason again answers the same. Another reason, a RETIRED
// agent or one with nothing submitted is 409 wrong_state, a stream_id that
// is not the agent's is 409 stream_moved, and the other refusals are as on
// the events route.
func (s *server) RevokeAgent(ctx context.Context, req generated.RevokeAgentRequestObject) (generated.RevokeAgentResponseObject, error) {
	if s.deps.Registry == nil {
		return nil, errNoRegistry
	}
	status, err := s.deps.Registry.Revoke(ctx, req.Fqdn, deref(req.Params.StreamId), string(req.Body.Reason))
	if err != nil {
		return s.refuseLifecycle(err, req.Fqdn, "revoke")
	}
	return generated.RevokeAgent200JSONResponse(s.agent(status)), nil
}

// CancelAgent answers POST /v2/agent/{fqdn}/cancel, which deletes an
// agent with nothing submitted, with the agent as it was. An agent whose
// ISSUANCE is submitted or issued is 409 wrong_state; the other answers
// are as on the revoke route.
func (s *server) CancelAgent(ctx context.Context, req generated.CancelAgentRequestObject) (generated.CancelAgentResponseObject, error) {
	if s.deps.Registry == nil {
		return nil, errNoRegistry
	}
	status, err := s.deps.Registry.Cancel(ctx, req.Fqdn, deref(req.Params.StreamId))
	if err == nil {
		return generated.CancelAgent200JSONResponse(s.agent(status)), nil
	}
	refused, err := s.refuseLifecycle(err, req.Fqdn, "cancel")
	if err != nil {
		return nil, err
	}
	return cancelRefusal{refused}, nil
}

// refuseLifecycle maps a refused revoke, cancel or retire to the revoke
// route's answers, or returns the error for an unknown fault.
func (s *server) refuseLifecycle(err error, fqdn, what string) (generated.RevokeAgentResponseObject, error) {
	var transition *registry.TransitionError
	wrongState := func(message string) (generated.RevokeAgentResponseObject, error) {
		return generated.RevokeAgent409JSONResponse{LifecycleConflictJSONResponse: generated.LifecycleConflictJSONResponse(apiError(codeWrongState, message))}, nil
	}
	switch {
	case errors.Is(err, registry.ErrAgentNotFound), errors.Is(err, registry.ErrInvalidDomain):
		return generated.RevokeAgent404JSONResponse{NotFoundJSONResponse: s.noAgent(fqdn)}, nil
	case errors.Is(err, registry.ErrStreamMoved):
		return generated.RevokeAgent409JSONResponse{LifecycleConflictJSONResponse: generated.LifecycleConflictJSONResponse(apiError(codeStreamMoved, err.Error()))}, nil
	case errors.Is(err, registry.ErrRevokedForAnotherReason):
		return wrongState("the agent is revoked for another reason; its log stream records one revocation")
	case errors.Is(err, registry.ErrNothingSubmitted):
		return wrongState("nothing of the agent is submitted, so it has no stream to revoke; cancel it instead")
	case errors.Is(err, registry.ErrIssuanceInProgress):
		return wrongState("issuance in progress: the agent's ISSUANCE is submitted to the transparency log; revoke it instead")
	case errors.As(err, &transition) && what == "cancel":
		return wrongState(fmt.Sprintf("the identity is issued: the agent is %s and its ISSUANCE is in the transparency log; revoke or retire it instead", transition.From))
	case errors.As(err, &transition) && what == "retire":
		return wrongState(fmt.Sprintf("the agent is %s; retire needs an ACTIVE agent", transition.From))
	case errors.As(err, &transition):
		return wrongState(fmt.Sprintf("the agent is %s; a %s needs an agent that is not RETIRED", transition.From, what))
	case errors.Is(err, registry.ErrEntryBusy):
		return generated.RevokeAgent503JSONResponse{BusyJSONResponse: s.busy()}, nil
	default:
		return nil, err
	}
}

// busy is the 503 a request gets when it ends while another call holds
// the agent.
func (s *server) busy() generated.BusyJSONResponse {
	return generated.BusyJSONResponse(apiError(codeSubmissionBusy, "another call holds this agent; retry"))
}

// cancelRefusal answers a refused cancel with the revoke route's answer:
// the two routes declare the same statuses and bodies.
type cancelRefusal struct {
	generated.RevokeAgentResponseObject
}

func (c cancelRefusal) VisitCancelAgentResponse(w http.ResponseWriter) error {
	return c.VisitRevokeAgentResponse(w)
}
