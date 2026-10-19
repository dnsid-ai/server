package server

import (
	"context"
	"net/http"

	"github.com/dnsid-ai/server/server/generated"
)

// unimplemented answers 501 for the routes of the reference contract that
// no slice has landed yet. The generated adapter needs every method of
// generated.StrictServerInterface. A slice that lands a route deletes its
// stub here and defines the method on server; it never overrides the stub,
// because a misspelt method on server would compile and leave the stub
// answering. The file is empty when the contract is complete.
type unimplemented struct{}

var notImplemented = generated.ErrorResponse{Error: "not_implemented", Message: "this route is not implemented yet"}

func (unimplemented) ListAgents(context.Context, generated.ListAgentsRequestObject) (generated.ListAgentsResponseObject, error) {
	return generated.ListAgentsdefaultJSONResponse{StatusCode: http.StatusNotImplemented, Body: notImplemented}, nil
}

func (unimplemented) CreateAgent(context.Context, generated.CreateAgentRequestObject) (generated.CreateAgentResponseObject, error) {
	return generated.CreateAgentdefaultJSONResponse{StatusCode: http.StatusNotImplemented, Body: notImplemented}, nil
}

func (unimplemented) CancelAgent(context.Context, generated.CancelAgentRequestObject) (generated.CancelAgentResponseObject, error) {
	return generated.CancelAgentdefaultJSONResponse{StatusCode: http.StatusNotImplemented, Body: notImplemented}, nil
}

func (unimplemented) SubmitChallenge(context.Context, generated.SubmitChallengeRequestObject) (generated.SubmitChallengeResponseObject, error) {
	return generated.SubmitChallengedefaultJSONResponse{StatusCode: http.StatusNotImplemented, Body: notImplemented}, nil
}

func (unimplemented) GetAgentEvents(context.Context, generated.GetAgentEventsRequestObject) (generated.GetAgentEventsResponseObject, error) {
	return generated.GetAgentEventsdefaultJSONResponse{StatusCode: http.StatusNotImplemented, Body: notImplemented}, nil
}

func (unimplemented) GetIdentityRecord(context.Context, generated.GetIdentityRecordRequestObject) (generated.GetIdentityRecordResponseObject, error) {
	return generated.GetIdentityRecorddefaultJSONResponse{StatusCode: http.StatusNotImplemented, Body: notImplemented}, nil
}

func (unimplemented) RejectAgent(context.Context, generated.RejectAgentRequestObject) (generated.RejectAgentResponseObject, error) {
	return generated.RejectAgentdefaultJSONResponse{StatusCode: http.StatusNotImplemented, Body: notImplemented}, nil
}

func (unimplemented) RetireAgent(context.Context, generated.RetireAgentRequestObject) (generated.RetireAgentResponseObject, error) {
	return generated.RetireAgentdefaultJSONResponse{StatusCode: http.StatusNotImplemented, Body: notImplemented}, nil
}

func (unimplemented) RevokeAgent(context.Context, generated.RevokeAgentRequestObject) (generated.RevokeAgentResponseObject, error) {
	return generated.RevokeAgentdefaultJSONResponse{StatusCode: http.StatusNotImplemented, Body: notImplemented}, nil
}

func (unimplemented) SubmitSignature(context.Context, generated.SubmitSignatureRequestObject) (generated.SubmitSignatureResponseObject, error) {
	return generated.SubmitSignaturedefaultJSONResponse{StatusCode: http.StatusNotImplemented, Body: notImplemented}, nil
}

func (unimplemented) GetAgentStatus(context.Context, generated.GetAgentStatusRequestObject) (generated.GetAgentStatusResponseObject, error) {
	return generated.GetAgentStatusdefaultJSONResponse{StatusCode: http.StatusNotImplemented, Body: notImplemented}, nil
}

func (unimplemented) SubmitPreparedEvent(context.Context, generated.SubmitPreparedEventRequestObject) (generated.SubmitPreparedEventResponseObject, error) {
	return generated.SubmitPreparedEventdefaultJSONResponse{StatusCode: http.StatusNotImplemented, Body: notImplemented}, nil
}

func (unimplemented) PrepareIssuance(context.Context, generated.PrepareIssuanceRequestObject) (generated.PrepareIssuanceResponseObject, error) {
	return generated.PrepareIssuancedefaultJSONResponse{StatusCode: http.StatusNotImplemented, Body: notImplemented}, nil
}

func (unimplemented) PrepareKeyRotation(context.Context, generated.PrepareKeyRotationRequestObject) (generated.PrepareKeyRotationResponseObject, error) {
	return generated.PrepareKeyRotationdefaultJSONResponse{StatusCode: http.StatusNotImplemented, Body: notImplemented}, nil
}

func (unimplemented) ListAPIKeys(context.Context, generated.ListAPIKeysRequestObject) (generated.ListAPIKeysResponseObject, error) {
	return generated.ListAPIKeysdefaultJSONResponse{StatusCode: http.StatusNotImplemented, Body: notImplemented}, nil
}

func (unimplemented) CreateAPIKey(context.Context, generated.CreateAPIKeyRequestObject) (generated.CreateAPIKeyResponseObject, error) {
	return generated.CreateAPIKeydefaultJSONResponse{StatusCode: http.StatusNotImplemented, Body: notImplemented}, nil
}

func (unimplemented) RevokeAPIKey(context.Context, generated.RevokeAPIKeyRequestObject) (generated.RevokeAPIKeyResponseObject, error) {
	return generated.RevokeAPIKeydefaultJSONResponse{StatusCode: http.StatusNotImplemented, Body: notImplemented}, nil
}
