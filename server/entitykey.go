package server

import (
	"encoding/json"
	"net/http"
)

// handleEntityKey serves the entity key JWKS, the ek document every
// record points at, on the entity's own name at registry.EntityKeyPath:
// exactly one record-signing key, Ed25519, with kid and alg, which is
// what a relying party verifies sg with. The host router sends the
// entity's name here; when the entity is reached at the base URL, New
// registers the same handler on the API mux.
func (s *server) handleEntityKey(w http.ResponseWriter, _ *http.Request) {
	key, err := s.registry.EntityJWK()
	if err != nil {
		http.Error(w, "the entity key cannot be published", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, keySet{Keys: []map[string]json.RawMessage{key}})
}
