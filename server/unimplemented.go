package server

import "net/http"

// The ServerInterface methods no slice has implemented yet. Each answers
// 501 in the error shape so the route exists, the auth middleware guards
// it and a client sees a stable code rather than a 404. A slice that
// implements an operation deletes its method here and adds the real one
// beside the code it calls.

// ListAgents implements ServerInterface. Slice 5.
func (s *server) ListAgents(w http.ResponseWriter, r *http.Request, _ ListAgentsParams) {
	notImplemented(w, r)
}

// CreateAgent implements ServerInterface. Step 2.2.
func (s *server) CreateAgent(w http.ResponseWriter, r *http.Request, _ CreateAgentParams) {
	notImplemented(w, r)
}

// GetAgentStatus implements ServerInterface. Step 2.3.
func (s *server) GetAgentStatus(w http.ResponseWriter, r *http.Request, _ FQDN) {
	notImplemented(w, r)
}

// SubmitChallenge implements ServerInterface. Step 2.4.
func (s *server) SubmitChallenge(w http.ResponseWriter, r *http.Request, _ FQDN) {
	notImplemented(w, r)
}

// GetIdentityRecord implements ServerInterface. Step 4.2.
func (s *server) GetIdentityRecord(w http.ResponseWriter, r *http.Request, _ FQDN) {
	notImplemented(w, r)
}

// SubmitSignature implements ServerInterface. Step 4.2.
func (s *server) SubmitSignature(w http.ResponseWriter, r *http.Request, _ FQDN) {
	notImplemented(w, r)
}

// ListAgentEvents implements ServerInterface. Step 5.1.
func (s *server) ListAgentEvents(w http.ResponseWriter, r *http.Request, _ FQDN, _ ListAgentEventsParams) {
	notImplemented(w, r)
}

// RevokeAgent implements ServerInterface. Step 5.2.
func (s *server) RevokeAgent(w http.ResponseWriter, r *http.Request, _ FQDN) {
	notImplemented(w, r)
}

// CancelAgent implements ServerInterface. Step 5.2.
func (s *server) CancelAgent(w http.ResponseWriter, r *http.Request, _ FQDN) {
	notImplemented(w, r)
}

// RetireAgent implements ServerInterface. Step 5.4.
func (s *server) RetireAgent(w http.ResponseWriter, r *http.Request, _ FQDN) {
	notImplemented(w, r)
}

// RejectAgent implements ServerInterface. Step 6.3.
func (s *server) RejectAgent(w http.ResponseWriter, r *http.Request, _ FQDN) {
	notImplemented(w, r)
}

// PrepareIssuance implements ServerInterface. Step 7.3.
func (s *server) PrepareIssuance(w http.ResponseWriter, r *http.Request, _ FQDN, _ PrepareIssuanceParams) {
	notImplemented(w, r)
}

// SubmitLogEvent implements ServerInterface. Step 7.3.
func (s *server) SubmitLogEvent(w http.ResponseWriter, r *http.Request, _ FQDN, _ SubmitLogEventParams) {
	notImplemented(w, r)
}

// PrepareKeyRotation implements ServerInterface. Step 8.1.
func (s *server) PrepareKeyRotation(w http.ResponseWriter, r *http.Request, _ FQDN, _ PrepareKeyRotationParams) {
	notImplemented(w, r)
}

// ExchangeToken implements ServerInterface. Step 9.2.
func (s *server) ExchangeToken(w http.ResponseWriter, r *http.Request) {
	notImplemented(w, r)
}
