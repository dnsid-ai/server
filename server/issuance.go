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
	"math"
	"net/http"

	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/server/generated"
)

// maxEntryBytes bounds a submitted entry: a tiled log's entry bundle
// prefixes each entry with a uint16 length, so no entry can be longer.
const maxEntryBytes = math.MaxUint16

// PrepareIssuance answers GET /v2/agent/{fqdn}/prepare/issuance
// with the agent's ISSUANCE entry as the registry prepared and signed it
// at the registration, for the agent to countersign and submit unchanged.
// It creates nothing. A name the registry does not hold is 404 not_found,
// and an agent whose ISSUANCE is in the log is 409 wrong_state.
func (s *server) PrepareIssuance(ctx context.Context, req generated.PrepareIssuanceRequestObject) (generated.PrepareIssuanceResponseObject, error) {
	if s.deps.Registry == nil {
		return nil, errNoRegistry
	}
	entry, err := s.deps.Registry.PreparedIssuance(ctx, req.Fqdn)
	switch {
	case err == nil:
		return issuanceEntry(entry), nil
	case errors.Is(err, registry.ErrAgentNotFound), errors.Is(err, registry.ErrInvalidDomain):
		return generated.PrepareIssuance404JSONResponse{NotFoundJSONResponse: s.noAgent(req.Fqdn)}, nil
	case errors.Is(err, registry.ErrIssuanceLogged):
		message := "the agent's ISSUANCE is in the transparency log; a new ISSUANCE is prepared only for a new registration of the name"
		return generated.PrepareIssuance409JSONResponse{WrongStateJSONResponse: generated.WrongStateJSONResponse(apiError(codeWrongState, message))}, nil
	default:
		return nil, err
	}
}

// issuanceEntry is the ISSUANCE entry PrepareIssuance answers.
type issuanceEntry []byte

func (e issuanceEntry) VisitPrepareIssuanceResponse(w http.ResponseWriter) error {
	return writePreparedEntry(w, e)
}

// SubmitEntry answers POST /v2/agent/{fqdn}/events:
// the body is a prepared entry the agent signed, an ISSUANCE with its
// countersignature or a KEY_ROTATION with its previous and new keys'
// signatures, which the registry journals and appends on its own. It
// answers 202 queued with the entry's hash until the entry is in the
// log, and 200 logged with its index and reference after; the client
// reads the index from the status route's chain_head, or gets it by
// sending the same bytes again. A body over the entry size is 400; what
// the registry refuses is 404 not_found, 409 wrong_state or
// stream_moved, 422
// invalid_entry, preparation_mismatch or signature_invalid, 503
// tlog_unavailable when an accepted ISSUANCE cannot be read back, and 503
// submission_busy when the request ends while another call holds the
// agent; initial acceptance waits for journaling, not contact
// with the log.
func (s *server) SubmitEntry(ctx context.Context, req generated.SubmitEntryRequestObject) (generated.SubmitEntryResponseObject, error) {
	if s.deps.Registry == nil {
		return nil, errNoRegistry
	}
	var entry []byte
	if req.Body != nil {
		entry = *req.Body
	}
	if len(entry) > maxEntryBytes {
		return generated.SubmitEntry400JSONResponse{BadRequestJSONResponse: generated.BadRequestJSONResponse(apiError(codeBadRequest,
			fmt.Sprintf("the entry is %d bytes; an entry is at most %d", len(entry), maxEntryBytes)))}, nil
	}
	result, err := s.deps.Registry.Submit(ctx, req.Fqdn, entry)
	if err != nil {
		return s.refuseSubmit(ctx, err, req.Fqdn)
	}
	if result.State != registry.SubmissionLogged {
		return generated.SubmitEntry202JSONResponse{State: generated.SubmissionStateQueued, EntryHash: result.EntryHash}, nil
	}
	logged := generated.SubmitEntry200JSONResponse{
		State:     generated.SubmissionStateLogged,
		EntryHash: result.EntryHash,
		Index:     &result.Index,
		EventRef:  &result.LogRef,
	}
	if result.KeyID != "" {
		logged.KeyId = &result.KeyID
	}
	return logged, nil
}

// refuseSubmit maps a refused submission to the route's answers, or
// returns the error for an unknown fault.
func (s *server) refuseSubmit(ctx context.Context, err error, fqdn string) (generated.SubmitEntryResponseObject, error) {
	var transition *registry.TransitionError
	unprocessable := func(code errorCode) (generated.SubmitEntryResponseObject, error) {
		return generated.SubmitEntry422JSONResponse(apiError(code, err.Error())), nil
	}
	wrongState := func(message string) (generated.SubmitEntryResponseObject, error) {
		return generated.SubmitEntry409JSONResponse(apiError(codeWrongState, message)), nil
	}
	switch {
	case errors.Is(err, registry.ErrAgentNotFound), errors.Is(err, registry.ErrInvalidDomain):
		return generated.SubmitEntry404JSONResponse{NotFoundJSONResponse: s.noAgent(fqdn)}, nil
	case errors.Is(err, registry.ErrStreamMoved):
		return generated.SubmitEntry409JSONResponse(apiError(codeStreamMoved, err.Error())), nil
	case errors.As(err, &transition) && transition.From == transition.To:
		// An ACTIVE agent refuses only an ISSUANCE whose stream moved on.
		return wrongState("the agent's stream has moved past this entry; read the status route's chain_head")
	case errors.As(err, &transition):
		return wrongState(fmt.Sprintf("the agent is %s; an ISSUANCE entry activates an agent in PROVISIONING, and a KEY_ROTATION needs one that is ACTIVE", transition.From))
	case errors.Is(err, registry.ErrStaleKey), errors.Is(err, registry.ErrStaleChain):
		return wrongState(err.Error())
	case errors.Is(err, registry.ErrInvalidEntry):
		return unprocessable(codeInvalidEntry)
	case errors.Is(err, registry.ErrPreparationMismatch):
		return unprocessable(codePreparationMismatch)
	case errors.Is(err, registry.ErrSignatureInvalid):
		return unprocessable(codeSignatureInvalid)
	case errors.Is(err, registry.ErrEntryBusy):
		return generated.SubmitEntry503JSONResponse(apiError(codeSubmissionBusy, "another call holds this agent; retry with the same bytes")), nil
	case errors.Is(err, registry.ErrLogUnavailable):
		if r, ok := ctx.Value(requestKey{}).(*http.Request); ok {
			s.errs.logFailure(r, http.StatusServiceUnavailable, err)
		}
		return generated.SubmitEntry503JSONResponse(apiError(codeTLogUnavailable,
			"the transparency log did not answer; retry with the same bytes")), nil
	default:
		return nil, err
	}
}
