package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/server/generated"
)

// The stable error codes of the log's write routes.
const (
	codeIssuanceExists = "issuance_exists"
	codeBadRequest     = "bad_request"
)

// PrepareIssuance answers POST /api/v1/agent/{fqdn}/tlog/issuance/prepare
// with the agent's ISSUANCE entry as the registry prepared and signed it,
// for the agent to countersign and submit unchanged: 201, or 200 for a
// replay under the same Idempotency-Key, with the log reference the entry
// is bound to in DNSID-Log-Reference. The document requires the key;
// what the registry refuses is 404 not_found, 409 wrong_state for an
// agent not in PROVISIONING, 409 issuance_exists for another key, and 503
// tlog_unavailable with no log.
func (s *server) PrepareIssuance(ctx context.Context, req generated.PrepareIssuanceRequestObject) (generated.PrepareIssuanceResponseObject, error) {
	if s.deps.Registry == nil {
		return nil, errNoRegistry
	}
	entry, lr, replayed, err := s.deps.Registry.PrepareIssuance(ctx, req.Fqdn, req.Params.IdempotencyKey)
	if err != nil {
		return refusePrepare(err, req.Fqdn)
	}
	status := http.StatusCreated
	if replayed {
		status = http.StatusOK
	}
	return preparedEntry{status: status, lr: lr, entry: entry}, nil
}

// preparedEntry is a prepare route's answer: the entry's exact bytes,
// which the generated response type would re-encode, with the headers
// the route sets. It is never cached, since a replay must come back here.
type preparedEntry struct {
	status int
	lr     string
	entry  []byte
}

func (p preparedEntry) VisitPrepareIssuanceResponse(w http.ResponseWriter) error {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("DNSID-Log-Reference", p.lr)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(p.status)
	_, err := w.Write(p.entry)
	return err
}

// refusePrepare maps a refused preparation to the route's answers, or
// returns the error for an unknown fault.
func refusePrepare(err error, fqdn string) (generated.PrepareIssuanceResponseObject, error) {
	var transition *registry.TransitionError
	switch {
	case errors.Is(err, registry.ErrAgentNotFound), errors.Is(err, registry.ErrInvalidDomain):
		return generated.PrepareIssuance404JSONResponse{NotFoundJSONResponse: noAgent(fqdn)}, nil
	case errors.As(err, &transition):
		return generated.PrepareIssuance409JSONResponse{WrongStateJSONResponse: generated.WrongStateJSONResponse{Error: codeWrongState,
			Message: fmt.Sprintf("the agent is %s; an ISSUANCE entry is prepared for an agent in PROVISIONING", transition.From)}}, nil
	case errors.Is(err, registry.ErrIssuanceExists):
		return generated.PrepareIssuance409JSONResponse{WrongStateJSONResponse: generated.WrongStateJSONResponse{Error: codeIssuanceExists,
			Message: "an ISSUANCE entry is already prepared for this agent under another Idempotency-Key"}}, nil
	case errors.Is(err, registry.ErrNoIdempotencyKey):
		return generated.PrepareIssuance400JSONResponse{BadRequestJSONResponse: generated.BadRequestJSONResponse{Error: codeBadRequest,
			Message: "Idempotency-Key is required"}}, nil
	case errors.Is(err, registry.ErrNoLog):
		return generated.PrepareIssuancedefaultJSONResponse{StatusCode: http.StatusServiceUnavailable, Body: noLog()}, nil
	default:
		return nil, err
	}
}

// noLog is the 503 body of a write that needs the log on a server with
// none.
func noLog() generated.ErrorResponse {
	return generated.ErrorResponse{Error: codeTLogUnavailable, Message: "this server has no transparency log"}
}
