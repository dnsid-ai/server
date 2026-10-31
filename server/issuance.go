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

// PrepareIssuance answers POST /api/v1/agent/{fqdn}/tlog/issuance/prepare
// with the agent's ISSUANCE entry as the registry prepared and signed it,
// for the agent to countersign and submit unchanged: 201, or 200 for the
// preparation already made. The entry names its stream in its own lr
// member, and the deprecated Idempotency-Key is ignored. What the registry
// refuses is 404 not_found, 409 wrong_state for an agent not in
// PROVISIONING, and 503 tlog_unavailable with no transparency log.
func (s *server) PrepareIssuance(ctx context.Context, req generated.PrepareIssuanceRequestObject) (generated.PrepareIssuanceResponseObject, error) {
	if s.deps.Registry == nil {
		return nil, errNoRegistry
	}
	entry, existing, err := s.deps.Registry.PrepareIssuance(ctx, req.Fqdn)
	if err != nil {
		return s.refusePrepare(err, req.Fqdn)
	}
	status := http.StatusCreated
	if existing {
		status = http.StatusOK
	}
	return preparedEntry{status: status, entry: entry}, nil
}

// preparedEntry is a prepare route's answer: the entry's exact bytes,
// which the generated response type would re-encode. It is never
// cached, since a repeated call must reach the server.
type preparedEntry struct {
	status int
	entry  []byte
}

func (p preparedEntry) VisitPrepareIssuanceResponse(w http.ResponseWriter) error {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(p.status)
	_, err := w.Write(p.entry)
	return err
}

// refusePrepare maps a refused preparation to the route's answers, or
// returns the error for an unknown fault.
func (s *server) refusePrepare(err error, fqdn string) (generated.PrepareIssuanceResponseObject, error) {
	var transition *registry.TransitionError
	switch {
	case errors.Is(err, registry.ErrAgentNotFound), errors.Is(err, registry.ErrInvalidDomain):
		return generated.PrepareIssuance404JSONResponse{NotFoundJSONResponse: s.noAgent(fqdn)}, nil
	case errors.As(err, &transition):
		return generated.PrepareIssuance409JSONResponse{WrongStateJSONResponse: generated.WrongStateJSONResponse(s.codes.body(keyWrongState,
			fmt.Sprintf("the agent is %s; an ISSUANCE entry is prepared for an agent in PROVISIONING", transition.From)))}, nil
	case errors.Is(err, registry.ErrNoTransparencyLog):
		return generated.PrepareIssuancedefaultJSONResponse{StatusCode: http.StatusServiceUnavailable, Body: s.noLog()}, nil
	default:
		return nil, err
	}
}

// noLog is the 503 body of a write that needs the log on a server with
// none.
func (s *server) noLog() generated.ErrorResponse {
	return s.codes.body(keyTLogUnavailable, "this server has no transparency log to append to")
}

// SubmitPreparedEvent answers POST /api/v1/agent/{fqdn}/tlog/events: the
// body is the prepared entry with the agent's countersignature added,
// which the registry journals and appends on its own, moving the agent to
// ACTIVE. It answers 202 submitting with the entry's hash until the entry
// is in the log, and 200 accepted with its index and reference after; the
// client gets the index by sending the same bytes again, or by polling
// the status route's chain_record_status and then resubmitting once. The
// deprecated Idempotency-Key is ignored. A body over the entry size is
// 400; what the registry refuses is 404 not_found or
// preparation_not_found, 409 wrong_state, or submission_busy while
// another call holds the agent before the entry is marked, 422
// invalid_entry, preparation_mismatch or signature_invalid, and 503
// submission_indeterminate for a marked entry whose journal row is lost,
// or tlog_unavailable when the log did not answer or there is none, with
// nothing submitted. A KEY_ROTATION entry is invalid_entry until rotation
// lands.
func (s *server) SubmitPreparedEvent(ctx context.Context, req generated.SubmitPreparedEventRequestObject) (generated.SubmitPreparedEventResponseObject, error) {
	if s.deps.Registry == nil {
		return nil, errNoRegistry
	}
	var entry []byte
	if req.Body != nil {
		entry = *req.Body
	}
	if len(entry) > maxEntryBytes {
		return generated.SubmitPreparedEvent400JSONResponse{BadRequestJSONResponse: generated.BadRequestJSONResponse(s.codes.body(keyBadRequest,
			fmt.Sprintf("the entry is %d bytes; an entry is at most %d", len(entry), maxEntryBytes)))}, nil
	}
	result, err := s.deps.Registry.Activate(ctx, req.Fqdn, entry)
	if err != nil {
		return s.refuseSubmit(err, req.Fqdn)
	}
	if result.State != registry.IssuanceAccepted {
		return generated.SubmitPreparedEvent202JSONResponse{State: generated.SubmissionStateSubmitting, EntryHash: result.EntryHash}, nil
	}
	return generated.SubmitPreparedEvent200JSONResponse{
		State:     generated.SubmissionStateAccepted,
		EntryHash: result.EntryHash,
		Index:     &result.Index,
		Lr:        &result.LogRef,
	}, nil
}

// refuseSubmit maps a refused submission to the route's answers, or
// returns the error for an unknown fault.
func (s *server) refuseSubmit(err error, fqdn string) (generated.SubmitPreparedEventResponseObject, error) {
	var transition *registry.TransitionError
	unprocessable := func(key errorKey) (generated.SubmitPreparedEventResponseObject, error) {
		return generated.SubmitPreparedEvent422JSONResponse(s.codes.body(key, err.Error())), nil
	}
	switch {
	case errors.Is(err, registry.ErrAgentNotFound), errors.Is(err, registry.ErrInvalidDomain):
		return generated.SubmitPreparedEvent404JSONResponse{NotFoundJSONResponse: s.noAgent(fqdn)}, nil
	case errors.Is(err, registry.ErrIssuanceNotPrepared):
		return generated.SubmitPreparedEvent404JSONResponse{NotFoundJSONResponse: generated.NotFoundJSONResponse(s.codes.body(keyPreparationNotFound,
			"no ISSUANCE entry is prepared for this agent; prepare one first"))}, nil
	case errors.As(err, &transition):
		return generated.SubmitPreparedEvent409JSONResponse{WrongStateJSONResponse: generated.WrongStateJSONResponse(s.codes.body(keyWrongState,
			fmt.Sprintf("the agent is %s; an ISSUANCE entry activates an agent in PROVISIONING", transition.From)))}, nil
	case errors.Is(err, registry.ErrInvalidEntry):
		return unprocessable(keyInvalidEntry)
	case errors.Is(err, registry.ErrPreparationMismatch):
		return unprocessable(keyPreparationMismatch)
	case errors.Is(err, registry.ErrSignatureInvalid):
		return unprocessable(keySignatureInvalid)
	case errors.Is(err, registry.ErrEntryBusy):
		return generated.SubmitPreparedEvent409JSONResponse{WrongStateJSONResponse: generated.WrongStateJSONResponse(s.codes.body(keyEntryBusy,
			"a submission for this agent is in progress; retry with the same bytes"))}, nil
	case errors.Is(err, registry.ErrEntryIndeterminate):
		return generated.SubmitPreparedEvent503JSONResponse(s.codes.body(keyEntryIndeterminate,
			"the entry is marked submitting and its pending-entry row is lost, so the registry cannot finish it")), nil
	case errors.Is(err, registry.ErrLogUnavailable):
		return generated.SubmitPreparedEvent503JSONResponse(s.codes.body(keyTLogUnavailable,
			"the transparency log did not answer and nothing was submitted; retry with the same bytes")), nil
	case errors.Is(err, registry.ErrNoTransparencyLog):
		return generated.SubmitPreparedEvent503JSONResponse(s.noLog()), nil
	default:
		return nil, err
	}
}
