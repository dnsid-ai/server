package server

import "net/http"

// Error codes on the wire. Each is stable: clients and the conformance
// runner branch on them, never on the message.
const (
	codeInternal        = "internal_error"
	codeUnauthenticated = "unauthenticated"
)

// errorResponse is the one JSON error shape of the reference contract:
// a stable code under "error" and a human-readable message. The keys are
// the ones the dnsid-go client decodes into its RegistryAPIError.
type errorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

// writeError writes an errorResponse with the given status.
func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, errorResponse{Error: code, Message: message})
}
