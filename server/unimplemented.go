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

// ListAgents answers GET /api/v1/agent with 501.
func (unimplemented) ListAgents(context.Context, generated.ListAgentsRequestObject) (generated.ListAgentsResponseObject, error) {
	return generated.ListAgentsdefaultJSONResponse{StatusCode: http.StatusNotImplemented, Body: notImplemented}, nil
}

// CancelAgent answers POST /api/v1/agent/{fqdn}/cancel with 501.
func (unimplemented) CancelAgent(context.Context, generated.CancelAgentRequestObject) (generated.CancelAgentResponseObject, error) {
	return generated.CancelAgentdefaultJSONResponse{StatusCode: http.StatusNotImplemented, Body: notImplemented}, nil
}

// GetAgentEvents answers GET /api/v1/agent/{fqdn}/events with 501.
func (unimplemented) GetAgentEvents(context.Context, generated.GetAgentEventsRequestObject) (generated.GetAgentEventsResponseObject, error) {
	return generated.GetAgentEventsdefaultJSONResponse{StatusCode: http.StatusNotImplemented, Body: notImplemented}, nil
}

// RejectAgent answers POST /api/v1/agent/{fqdn}/reject with 501.
func (unimplemented) RejectAgent(context.Context, generated.RejectAgentRequestObject) (generated.RejectAgentResponseObject, error) {
	return generated.RejectAgentdefaultJSONResponse{StatusCode: http.StatusNotImplemented, Body: notImplemented}, nil
}

// RetireAgent answers POST /api/v1/agent/{fqdn}/retire with 501.
func (unimplemented) RetireAgent(context.Context, generated.RetireAgentRequestObject) (generated.RetireAgentResponseObject, error) {
	return generated.RetireAgentdefaultJSONResponse{StatusCode: http.StatusNotImplemented, Body: notImplemented}, nil
}

// RevokeAgent answers POST /api/v1/agent/{fqdn}/revoke with 501.
func (unimplemented) RevokeAgent(context.Context, generated.RevokeAgentRequestObject) (generated.RevokeAgentResponseObject, error) {
	return generated.RevokeAgentdefaultJSONResponse{StatusCode: http.StatusNotImplemented, Body: notImplemented}, nil
}

// SubmitPreparedEvent answers POST /api/v1/agent/{fqdn}/tlog/events with 501.
func (unimplemented) SubmitPreparedEvent(context.Context, generated.SubmitPreparedEventRequestObject) (generated.SubmitPreparedEventResponseObject, error) {
	return generated.SubmitPreparedEventdefaultJSONResponse{StatusCode: http.StatusNotImplemented, Body: notImplemented}, nil
}

// PrepareIssuance answers POST /api/v1/agent/{fqdn}/tlog/issuance/prepare with 501.
func (unimplemented) PrepareIssuance(context.Context, generated.PrepareIssuanceRequestObject) (generated.PrepareIssuanceResponseObject, error) {
	return generated.PrepareIssuancedefaultJSONResponse{StatusCode: http.StatusNotImplemented, Body: notImplemented}, nil
}

// PrepareKeyRotation answers POST /api/v1/agent/{fqdn}/tlog/key-rotation/prepare with 501.
func (unimplemented) PrepareKeyRotation(context.Context, generated.PrepareKeyRotationRequestObject) (generated.PrepareKeyRotationResponseObject, error) {
	return generated.PrepareKeyRotationdefaultJSONResponse{StatusCode: http.StatusNotImplemented, Body: notImplemented}, nil
}

// ListAPIKeys answers GET /api/v1/api-keys with 501.
func (unimplemented) ListAPIKeys(context.Context, generated.ListAPIKeysRequestObject) (generated.ListAPIKeysResponseObject, error) {
	return generated.ListAPIKeysdefaultJSONResponse{StatusCode: http.StatusNotImplemented, Body: notImplemented}, nil
}

// CreateAPIKey answers POST /api/v1/api-keys with 501.
func (unimplemented) CreateAPIKey(context.Context, generated.CreateAPIKeyRequestObject) (generated.CreateAPIKeyResponseObject, error) {
	return generated.CreateAPIKeydefaultJSONResponse{StatusCode: http.StatusNotImplemented, Body: notImplemented}, nil
}

// RevokeAPIKey answers DELETE /api/v1/api-keys/{key_id} with 501.
func (unimplemented) RevokeAPIKey(context.Context, generated.RevokeAPIKeyRequestObject) (generated.RevokeAPIKeyResponseObject, error) {
	return generated.RevokeAPIKeydefaultJSONResponse{StatusCode: http.StatusNotImplemented, Body: notImplemented}, nil
}
