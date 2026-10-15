package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	codeForbidden       = "forbidden"

	// API keys (createAPIKey, listAPIKeys, revokeAPIKey).
	codeAPIKeyNotFound = "api_key_not_found"

	// Registration (createAgent).
	codeSelfManagedDisabled = "self_managed_disabled"
	codeInvalidName         = "invalid_name"
	codeInvalidPublicKey    = "invalid_public_key"
	codeAgentExists         = "agent_exists"
	codeZoneNotConfigured   = "zone_not_configured"

	// Agent routes (getAgentStatus and the rest under /agent/{fqdn}).
	codeAgentNotFound = "agent_not_found"

	// Challenge (submitChallenge).
	codeAgentNotProvisioning = "agent_not_provisioning"
	codeChallengeMismatch    = "challenge_mismatch"
	codeChallengeExpired     = "challenge_expired"
	codeSignatureInvalid     = "signature_invalid"
	// A self-managed agent's hosted key could not be read, or is not the
	// key it registered.
	codeOperationalKeyUnreachable = "operational_key_unreachable"
	codeOperationalKeyMismatch    = "operational_key_mismatch"

	// Paged lists (listAgents and listAgentEvents).
	codeInvalidCursor = "invalid_cursor"

	// Lifecycle (revokeAgent, cancelAgent, retireAgent): the state the
	// agent is in refuses the move.
	codeAgentRevoked   = "agent_revoked"
	codeAgentRetired   = "agent_retired"
	codeAgentNotActive = "agent_not_active"

	// Record (getIdentityRecord); submitSignature reuses signature_invalid.
	codeSigningKeyUnknown = "signing_key_unknown"

	// Log entries (prepareIssuance, prepareKeyRotation, submitLogEvent):
	// no log to write to, an entry that is not the one prepared, and a
	// stream that is not where the entry needs it.
	codeLogUnavailable   = "log_unavailable"
	codeLogEntryInvalid  = "log_entry_invalid"
	codeLogEntryConflict = "log_entry_conflict"
)

// maxBodyBytes bounds a request body. No document the reference contract
// accepts is anywhere near it.
const maxBodyBytes = 1 << 20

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

// readJSON decodes the request body into v. A missing, oversized or
// malformed body is the caller's error; the handler answers 400 with
// codeInvalidRequest and the returned message.
func readJSON(r *http.Request, v any) error {
	if r.Body == nil {
		return errors.New("a JSON body is required")
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil {
		return fmt.Errorf("reading the body: %w", err)
	}
	if len(body) > maxBodyBytes {
		return fmt.Errorf("the body is larger than %d bytes", maxBodyBytes)
	}
	if len(body) == 0 {
		return errors.New("a JSON body is required")
	}
	if err := json.Unmarshal(body, v); err != nil {
		return fmt.Errorf("the body is not the expected JSON: %w", err)
	}
	return nil
}
