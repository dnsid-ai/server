package server

import (
	"encoding/json"
	"net/http"

	"github.com/dnsid-ai/server/server/generated"
)

// keyDocumentCacheControl lets a relying party cache a key document for
// five minutes, which bounds how long a cache still sees a rotated or
// revoked key.
const keyDocumentCacheControl = "public, max-age=300"

// jwks is a JWK Set document as the draft and RFC 7517 shape it: the
// keys, each as the registry serves it with its kid and alg.
type jwks struct {
	Keys []json.RawMessage `json:"keys"`
}

// operationalKeyDocument serves the agent's operational key as a JWKS
// with exactly one key, completed with kid and alg at acceptance. It is
// served in every state today; what a REVOKED or RETIRED agent's host
// answers is for slice 5.
func operationalKeyDocument(w http.ResponseWriter, r *http.Request) {
	agent, ok := agentFrom(r.Context())
	if !ok {
		noDocument(w, r)
		return
	}
	key, err := json.Marshal(agent.OperationalKey)
	if err != nil {
		responseError(w, r, err)
		return
	}
	keyDocument(w, r, "operational", key)
}

// entityKeyDocument serves the entity key as a JWKS with exactly one
// key. The entity key is one for the whole registry, so the document is
// the same on every host that reaches the API, the entity's among them.
func (s *server) entityKeyDocument(w http.ResponseWriter, r *http.Request) {
	if s.deps.Registry == nil {
		responseError(w, r, errNoRegistry)
		return
	}
	keyDocument(w, r, "entity", s.deps.Registry.EntityKey())
}

// keyDocument answers a key document holding one key on GET or HEAD,
// cacheable for five minutes, and any other method 405 in the error
// shape. which names the document in the 405 message.
func keyDocument(w http.ResponseWriter, r *http.Request, which string, key json.RawMessage) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeJSON(w, http.StatusMethodNotAllowed, generated.ErrorResponse{Error: codeMethodNotAllowed,
			Message: "the " + which + " key document is read with GET"})
		return
	}
	w.Header().Set("Cache-Control", keyDocumentCacheControl)
	writeJSON(w, http.StatusOK, jwks{Keys: []json.RawMessage{key}})
}
