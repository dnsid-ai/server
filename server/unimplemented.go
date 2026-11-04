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
type unimplemented struct {
	notImplemented generated.ErrorResponse
}

// RejectAgent answers POST /api/v1/agent/{fqdn}/reject with 501.
func (u unimplemented) RejectAgent(context.Context, generated.RejectAgentRequestObject) (generated.RejectAgentResponseObject, error) {
	return generated.RejectAgentdefaultJSONResponse{StatusCode: http.StatusNotImplemented, Body: u.notImplemented}, nil
}

// SubmitSignature answers POST /api/v1/agent/{fqdn}/signature with 501.
// TODO(13.2): sign a self-managed agent's record with the owner's sg.
func (u unimplemented) SubmitSignature(context.Context, generated.SubmitSignatureRequestObject) (generated.SubmitSignatureResponseObject, error) {
	return generated.SubmitSignaturedefaultJSONResponse{StatusCode: http.StatusNotImplemented, Body: u.notImplemented}, nil
}

// PrepareKeyRotation answers POST /api/v1/agent/{fqdn}/tlog/key-rotation/prepare with 501.
func (u unimplemented) PrepareKeyRotation(context.Context, generated.PrepareKeyRotationRequestObject) (generated.PrepareKeyRotationResponseObject, error) {
	return generated.PrepareKeyRotationdefaultJSONResponse{StatusCode: http.StatusNotImplemented, Body: u.notImplemented}, nil
}

// ListAPIKeys answers GET /api/v1/api-keys with 501.
func (u unimplemented) ListAPIKeys(context.Context, generated.ListAPIKeysRequestObject) (generated.ListAPIKeysResponseObject, error) {
	return generated.ListAPIKeysdefaultJSONResponse{StatusCode: http.StatusNotImplemented, Body: u.notImplemented}, nil
}

// CreateAPIKey answers POST /api/v1/api-keys with 501.
func (u unimplemented) CreateAPIKey(context.Context, generated.CreateAPIKeyRequestObject) (generated.CreateAPIKeyResponseObject, error) {
	return generated.CreateAPIKeydefaultJSONResponse{StatusCode: http.StatusNotImplemented, Body: u.notImplemented}, nil
}

// RevokeAPIKey answers DELETE /api/v1/api-keys/{key_id} with 501.
func (u unimplemented) RevokeAPIKey(context.Context, generated.RevokeAPIKeyRequestObject) (generated.RevokeAPIKeyResponseObject, error) {
	return generated.RevokeAPIKeydefaultJSONResponse{StatusCode: http.StatusNotImplemented, Body: u.notImplemented}, nil
}
