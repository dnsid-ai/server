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

// The stable error codes the record routes answer with. A request that
// names a signing key other than the entity key gets a 422, as the
// document's default response, with the code a client expects.
const (
	codeSigningKidEmpty    = "signing_kid_empty"
	codeSigningKidMismatch = "signing_kid_mismatch"
	codeWrongState         = "wrong_state"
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
		return nil, &refusal{http.StatusNotFound, generated.ErrorResponse(noAgent(fqdn))}, nil
	default:
		return nil, nil, err
	}
	if agent.State == dnsidlog.AgentStateRetired || agent.State == dnsidlog.AgentStateRevoked {
		return nil, &refusal{http.StatusConflict, generated.ErrorResponse{Error: codeWrongState,
			Message: fmt.Sprintf("the agent is %s and its record is withdrawn", agent.State)}}, nil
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
		return generated.GetIdentityRecorddefaultJSONResponse{StatusCode: http.StatusUnprocessableEntity, Body: generated.ErrorResponse{
			Error: codeSigningKidEmpty, Message: "signingKid is required: the kid of the entity key, which the entity key document serves"}}, nil
	default:
		return generated.GetIdentityRecorddefaultJSONResponse{StatusCode: http.StatusUnprocessableEntity, Body: generated.ErrorResponse{
			Error: codeSigningKidMismatch, Message: fmt.Sprintf("the registry signs with the entity key %s, not %s", kid, req.Body.SigningKid)}}, nil
	}
	rec := s.deps.Registry.Record(agent)
	return generated.GetIdentityRecord200JSONResponse{
		Fqdn:             agent.FQDN,
		CanonicalContent: string(rec.CanonicalContent()),
		SigningKid:       kid,
		Tags:             dnsid.Tags(rec),
	}, nil
}

// SubmitSignature answers POST /api/v1/agent/{fqdn}/signature with the
// agent's record signed by the entity key, as the TXT record the
// registry publishes at _dnsid.<fqdn>. The registry holds the entity
// key, so the body's signature is read and ignored, and the record is
// rebuilt on every call, so a second call answers the same record.
func (s *server) SubmitSignature(ctx context.Context, req generated.SubmitSignatureRequestObject) (generated.SubmitSignatureResponseObject, error) {
	agent, refused, err := s.recordAgent(ctx, req.Fqdn)
	if err != nil {
		return nil, err
	}
	if refused != nil {
		switch refused.status {
		case http.StatusNotFound:
			return generated.SubmitSignature404JSONResponse{NotFoundJSONResponse: generated.NotFoundJSONResponse(refused.body)}, nil
		default:
			return generated.SubmitSignature409JSONResponse{WrongStateJSONResponse: generated.WrongStateJSONResponse(refused.body)}, nil
		}
	}
	value, err := s.deps.Registry.SignedRecord(agent)
	if err != nil {
		return nil, err
	}
	message := "the registry signs the record with its entity key and publishes it in the managed zone"
	return generated.SubmitSignature202JSONResponse{
		Fqdn:    agent.FQDN,
		Status:  generated.PublicationStatusPublishing,
		Message: &message,
		Records: []generated.DNSRecord{{
			Name:  registry.RecordName(agent.FQDN),
			Type:  "TXT",
			Ttl:   registry.RecordTTL,
			Value: value,
		}},
	}, nil
}
