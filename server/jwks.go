package server

import (
	"net/http"

	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/server/generated"
)

// operationalKeyCacheControl lets a relying party cache the operational
// key document for five minutes, which bounds how long a cache still
// sees a rotated or revoked key.
const operationalKeyCacheControl = "public, max-age=300"

// jwks is a JWK Set document as the draft and RFC 7517 shape it: the
// keys, each marshalled as the registry accepted and completed it.
type jwks struct {
	Keys []registry.OperationalKey `json:"keys"`
}

// operationalKeyDocument serves the agent's operational key as a JWKS
// with exactly one key, completed with kid and alg at acceptance, on GET
// or HEAD, and answers any other method 405 in the error shape. It is
// served in every state today; what a REVOKED or RETIRED agent's host
// answers is for slice 5.
func operationalKeyDocument(w http.ResponseWriter, r *http.Request) {
	agent, ok := agentFrom(r.Context())
	if !ok {
		noDocument(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeJSON(w, http.StatusMethodNotAllowed, generated.ErrorResponse{Error: codeMethodNotAllowed,
			Message: "the operational key document is read with GET"})
		return
	}
	w.Header().Set("Cache-Control", operationalKeyCacheControl)
	writeJSON(w, http.StatusOK, jwks{Keys: []registry.OperationalKey{agent.OperationalKey}})
}
