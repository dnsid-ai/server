package server

import "net/http"

// unimplemented answers 501 for the routes of the reference contract that
// no slice has landed yet. The generated route registration needs every
// method of ServerInterface. A slice that lands a route deletes its stub
// here and defines the method on server; it never overrides the stub,
// because a misspelt method on server would compile and leave the stub
// answering. The file is empty when the contract is complete.
type unimplemented struct{}

func notImplemented(w http.ResponseWriter) {
	writeJSON(w, http.StatusNotImplemented, ErrorResponse{Error: "not_implemented", Message: "this route is not implemented yet"})
}

func (unimplemented) ListAgents(w http.ResponseWriter, _ *http.Request, _ ListAgentsParams) {
	notImplemented(w)
}

func (unimplemented) CreateAgent(w http.ResponseWriter, _ *http.Request, _ CreateAgentParams) {
	notImplemented(w)
}

func (unimplemented) CancelAgent(w http.ResponseWriter, _ *http.Request, _ Fqdn) {
	notImplemented(w)
}

func (unimplemented) SubmitChallenge(w http.ResponseWriter, _ *http.Request, _ Fqdn) {
	notImplemented(w)
}

func (unimplemented) GetAgentEvents(w http.ResponseWriter, _ *http.Request, _ Fqdn, _ GetAgentEventsParams) {
	notImplemented(w)
}

func (unimplemented) GetIdentityRecord(w http.ResponseWriter, _ *http.Request, _ Fqdn) {
	notImplemented(w)
}

func (unimplemented) RejectAgent(w http.ResponseWriter, _ *http.Request, _ Fqdn) {
	notImplemented(w)
}

func (unimplemented) RetireAgent(w http.ResponseWriter, _ *http.Request, _ Fqdn) {
	notImplemented(w)
}

func (unimplemented) RevokeAgent(w http.ResponseWriter, _ *http.Request, _ Fqdn) {
	notImplemented(w)
}

func (unimplemented) SubmitSignature(w http.ResponseWriter, _ *http.Request, _ Fqdn) {
	notImplemented(w)
}

func (unimplemented) GetAgentStatus(w http.ResponseWriter, _ *http.Request, _ Fqdn) {
	notImplemented(w)
}

func (unimplemented) SubmitPreparedEvent(w http.ResponseWriter, _ *http.Request, _ Fqdn, _ SubmitPreparedEventParams) {
	notImplemented(w)
}

func (unimplemented) PrepareIssuance(w http.ResponseWriter, _ *http.Request, _ Fqdn, _ PrepareIssuanceParams) {
	notImplemented(w)
}

func (unimplemented) PrepareKeyRotation(w http.ResponseWriter, _ *http.Request, _ Fqdn, _ PrepareKeyRotationParams) {
	notImplemented(w)
}

func (unimplemented) ListAPIKeys(w http.ResponseWriter, _ *http.Request) {
	notImplemented(w)
}

func (unimplemented) CreateAPIKey(w http.ResponseWriter, _ *http.Request) {
	notImplemented(w)
}

func (unimplemented) RevokeAPIKey(w http.ResponseWriter, _ *http.Request, _ string) {
	notImplemented(w)
}
