package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"

	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/server/generated"
)

// The status_note of a lifecycle route whose entries are still in the
// journal: the state has changed and the registry appends them on its own.
const (
	revocationPendingNote         = "the REVOCATION entry is pending in the transparency log"
	issuanceRevocationPendingNote = "the ISSUANCE and REVOCATION entries are pending in the transparency log"
	retirementPendingNote         = "the RETIREMENT entry is pending in the transparency log"
)

// specReasons maps the reference contract's revocation reasons to the
// specification's codes.
var specReasons = map[generated.RevocationReason]string{
	generated.RevocationReasonOwnerRequest:  registry.ReasonCessationOfOperation,
	generated.RevocationReasonKeyCompromise: "keyCompromise",
}

// RevokeAgent answers POST /api/v1/agent/{fqdn}/revoke with 200 and the
// agent's status, CANCELLED when it had nothing submitted, with a
// status_note while its entries are pending; the same reason again
// answers the same. An agent_id that is not the agent is 409 wrong_agent,
// another reason or a RETIRED agent is 409 wrong_state, and the other
// refusals are as on the events route.
func (s *server) RevokeAgent(ctx context.Context, req generated.RevokeAgentRequestObject) (generated.RevokeAgentResponseObject, error) {
	if s.deps.Registry == nil {
		return nil, errNoRegistry
	}
	reason, ok := specReasons[req.Body.Reason]
	if !ok {
		return generated.RevokeAgent400JSONResponse{BadRequestJSONResponse: generated.BadRequestJSONResponse(s.codes.body(keyBadRequest,
			fmt.Sprintf("reason %q is not one this server takes", req.Body.Reason)))}, nil
	}
	agent, err := s.deps.Registry.Get(ctx, req.Fqdn)
	if err != nil {
		return s.refuseLifecycle(err, req.Fqdn, "revoke")
	}
	if req.Body.AgentId != agent.FQDN {
		return generated.RevokeAgent409JSONResponse{WrongStateJSONResponse: generated.WrongStateJSONResponse(s.codes.body(keyWrongAgent,
			fmt.Sprintf("agent_id %q is not the agent at %s", req.Body.AgentId, agent.FQDN)))}, nil
	}
	agent, pending, err := s.deps.Registry.Revoke(ctx, req.Fqdn, reason)
	if err != nil {
		return s.refuseLifecycle(err, req.Fqdn, "revoke")
	}
	return generated.RevokeAgent200JSONResponse(lifecycleResponse(agent, pending)), nil
}

// CancelAgent answers POST /api/v1/agent/{fqdn}/cancel, a revoke with
// owner_request of an agent with nothing submitted, with CANCELLED. An
// agent whose ISSUANCE is submitted or issued is 409 wrong_state; the
// other answers are as on the revoke route.
func (s *server) CancelAgent(ctx context.Context, req generated.CancelAgentRequestObject) (generated.CancelAgentResponseObject, error) {
	if s.deps.Registry == nil {
		return nil, errNoRegistry
	}
	agent, pending, err := s.deps.Registry.Cancel(ctx, req.Fqdn)
	if err == nil {
		return generated.CancelAgent200JSONResponse(lifecycleResponse(agent, pending)), nil
	}
	refused, err := s.refuseLifecycle(err, req.Fqdn, "cancel")
	if err != nil {
		return nil, err
	}
	return cancelRefusal{refused}, nil
}

// lifecycleResponse is a revoke's, cancel's or retire's 200 body. A
// pending REVOKED agent whose preparation is not accepted has its
// ISSUANCE queued ahead of the REVOCATION.
func lifecycleResponse(agent *registry.Agent, pending bool) generated.LifecycleResponse {
	body := generated.LifecycleResponse{Id: agent.FQDN, Status: agentRegistryStatus(agent)}
	if pending {
		note := revocationPendingNote
		switch {
		case agent.State == dnsidlog.AgentStateRetired:
			note = retirementPendingNote
		case agent.Issuance != nil && agent.Issuance.State == registry.IssuancePrepared:
			note = issuanceRevocationPendingNote
		}
		body.StatusNote = &note
	}
	return body
}

// refuseLifecycle maps a refused revoke, cancel or retire to the revoke
// route's answers, or returns the error for an unknown fault.
func (s *server) refuseLifecycle(err error, fqdn, what string) (generated.RevokeAgentResponseObject, error) {
	var transition *registry.TransitionError
	wrongState := func(message string) (generated.RevokeAgentResponseObject, error) {
		return generated.RevokeAgent409JSONResponse{WrongStateJSONResponse: generated.WrongStateJSONResponse(s.codes.body(keyWrongState, message))}, nil
	}
	unavailable := func(key errorKey, message string) (generated.RevokeAgentResponseObject, error) {
		return generated.RevokeAgentdefaultJSONResponse{StatusCode: http.StatusServiceUnavailable, Body: s.codes.body(key, message)}, nil
	}
	switch {
	case errors.Is(err, registry.ErrAgentNotFound), errors.Is(err, registry.ErrInvalidDomain):
		return generated.RevokeAgent404JSONResponse{NotFoundJSONResponse: s.noAgent(fqdn)}, nil
	case errors.Is(err, registry.ErrRevokedForAnotherReason):
		return wrongState("the agent is revoked for another reason; its log stream records one revocation")
	case errors.Is(err, registry.ErrIssuanceInProgress):
		return wrongState("issuance in progress: the agent's ISSUANCE is submitted to the transparency log; revoke it instead")
	case errors.As(err, &transition) && what == "cancel":
		return wrongState(fmt.Sprintf("the identity is issued: the agent is %s and its ISSUANCE is in the transparency log; revoke or retire it instead", transition.From))
	case errors.As(err, &transition) && what == "retire":
		return wrongState(fmt.Sprintf("the agent is %s; retire needs an ACTIVE agent", transition.From))
	case errors.As(err, &transition):
		return wrongState(fmt.Sprintf("the agent is %s; a %s needs an agent that is not RETIRED", transition.From, what))
	case errors.Is(err, registry.ErrEntryBusy):
		return generated.RevokeAgent409JSONResponse{WrongStateJSONResponse: generated.WrongStateJSONResponse(s.codes.body(keyEntryBusy,
			"a log entry for this agent is being submitted; retry"))}, nil
	case errors.Is(err, registry.ErrLogUnavailable):
		return unavailable(keyTLogUnavailable, "the transparency log did not answer and nothing changed; retry")
	default:
		return nil, err
	}
}

// cancelRefusal answers a refused cancel with the revoke route's answer:
// the two routes declare the same statuses and bodies.
type cancelRefusal struct {
	generated.RevokeAgentResponseObject
}

func (c cancelRefusal) VisitCancelAgentResponse(w http.ResponseWriter) error {
	return c.VisitRevokeAgentResponse(w)
}
