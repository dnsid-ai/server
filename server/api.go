package server

import (
	"errors"
	"net/http"
)

// Error codes on the wire. Each is stable: clients and the conformance
// runner branch on them, never on the message. The document lists them in
// the ErrorResponse schema; an operation's own codes join this list as
// the slice that implements it lands.
const (
	codeInternal        = "internal_error"
	codeInvalidRequest  = "invalid_request"
	codeNotImplemented  = "not_implemented"
	codeUnauthenticated = "unauthenticated"
)

// writeError writes the one JSON error shape of the reference contract,
// ErrorResponse from the document: a stable code under "error" and a
// human-readable message, the two keys the dnsid-go client decodes into
// its RegistryAPIError.
func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, ErrorResponse{Error: code, Message: message})
}

// handleParamError is the ErrorHandlerFunc of the generated registration:
// a path, query or header parameter the generated wrapper could not bind
// is answered 400 in the error shape before the handler runs. Every error
// the wrapper reports is the caller's, so there is one status.
func (s *server) handleParamError(w http.ResponseWriter, _ *http.Request, err error) {
	writeError(w, http.StatusBadRequest, codeInvalidRequest, err.Error())
}

// notImplemented answers an operation the document describes but no slice
// has implemented yet. It is deleted from unimplemented.go as each lands.
func notImplemented(w http.ResponseWriter, r *http.Request) {
	writeError(w, http.StatusNotImplemented, codeNotImplemented, r.Method+" "+r.URL.Path+" is in the contract but not implemented yet")
}

// paramError reports whether err is one the generated wrapper raises for a
// request it could not bind; it exists so a test can name the condition.
func paramError(err error) bool {
	var required *RequiredParamError
	var invalid *InvalidParamFormatError
	var tooMany *TooManyValuesForParamError
	var unmarshal *UnmarshalingParamError
	return errors.As(err, &required) || errors.As(err, &invalid) || errors.As(err, &tooMany) || errors.As(err, &unmarshal)
}
