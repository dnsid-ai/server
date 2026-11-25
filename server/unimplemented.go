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
