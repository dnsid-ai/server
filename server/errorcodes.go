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
	"log/slog"
	"net/http"

	"github.com/dnsid-ai/server/server/generated"
)

// errorCode is the stable code in the error member of a refusal, which a
// client may branch on. The Error codes section of docs/surface.md lists
// each with its status, in the order of the constants below.
type errorCode string

// The error codes.
const (
	codeInvalidDomain       errorCode = "invalid_domain"
	codeDomainOutsideZone   errorCode = "domain_outside_zone"
	codeDomainReserved      errorCode = "domain_reserved"
	codeApexNeedsAddress    errorCode = "apex_needs_address"
	codeInvalidPublicKey    errorCode = "invalid_public_key"
	codeInvalidCapabilities errorCode = "invalid_capabilities_url"
	codeAgentExists         errorCode = "agent_exists"
	codeNotFound            errorCode = "not_found"
	codeMethodNotAllowed    errorCode = "method_not_allowed"
	codeBadRequest          errorCode = "bad_request"
	codeInvalidCursor       errorCode = "invalid_cursor"
	codeWrongState          errorCode = "wrong_state"
	codeStreamMoved         errorCode = "stream_moved"
	codeInvalidEntry        errorCode = "invalid_entry"
	codePreparationMismatch errorCode = "preparation_mismatch"
	codeSignatureInvalid    errorCode = "signature_invalid"
	codeSubmissionBusy      errorCode = "submission_busy"
	codeTLogUnavailable     errorCode = "tlog_unavailable"
	codeUnauthorized        errorCode = "unauthorized"
	codeForbidden           errorCode = "forbidden"
	codeInternal            errorCode = "internal"
	codeRequestTooLarge     errorCode = "request_too_large"
)

// apiError is the error body for code with message.
func apiError(code errorCode, message string) generated.ErrorResponse {
	return generated.ErrorResponse{Error: string(code), Message: message}
}

// errorLog logs a request that failed, and answers it 500.
type errorLog struct {
	logger *slog.Logger
}

// requestError answers a request whose parameters the generated wrapper
// could not bind or whose body the generated adapter could not decode.
func requestError(w http.ResponseWriter, _ *http.Request, err error) {
	writeJSON(w, http.StatusBadRequest, apiError(codeBadRequest, err.Error()))
}

// responseError answers a request whose handler returned an error or
// whose response could not be written, and logs the error.
func (e errorLog) responseError(w http.ResponseWriter, r *http.Request, err error) {
	e.logFailure(r, http.StatusInternalServerError, err)
	writeJSON(w, http.StatusInternalServerError, apiError(codeInternal, "internal error"))
}

// logFailure writes one line for a request answered status because of
// err, unless err is a cancelled context.
func (e errorLog) logFailure(r *http.Request, status int, err error) {
	if errors.Is(err, context.Canceled) {
		return
	}
	e.logger.ErrorContext(r.Context(), "request failed", "method", r.Method, "path", r.URL.Path, "status", status, "error", err)
}
