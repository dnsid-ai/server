package server

import (
	"encoding/json"
	"net/http"

	"github.com/dnsid-ai/server/registry"
)

// keySet is a JWKS document: the keys as maps so each is served with the
// members the registry decided on and nothing re-encoded.
type keySet struct {
	Keys []map[string]json.RawMessage `json:"keys"`
}

// operationalKeyTombstone is what a REVOKED agent's ku URL serves instead
// of a key set, with status 410: a relying party that still holds the old
// key learns it is gone rather than finding nothing.
type operationalKeyTombstone struct {
	Status string `json:"status"`
}

// tombstoneRevoked is the one status a tombstone carries.
const tombstoneRevoked = "revoked"

// handleOperationalKey serves the JWKS of the agent the host router found
// for the request's Host, at registry.OperationalKeyPath, the ku URL of
// the agent's record. Every stored agent has a key to serve, in
// PROVISIONING as much as ACTIVE, since the record is published before the
// challenge is answered (ADR 0001), and in RETIRED, since an identity
// ended in good standing keeps its key verifiable. A REVOKED agent's key
// must not be trusted, so its URL answers 410 with a tombstone and no
// keys.
func (s *server) handleOperationalKey(w http.ResponseWriter, r *http.Request) {
	agent, ok := agentFrom(r.Context())
	if !ok {
		http.NotFound(w, r)
		return
	}
	if agent.State == registry.StateRevoked {
		writeJSON(w, http.StatusGone, operationalKeyTombstone{Status: tombstoneRevoked})
		return
	}
	key, err := registry.PublishedKey(agent.OperationalKey.JWK)
	if err != nil {
		http.Error(w, "the agent's operational key cannot be published", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, keySet{Keys: []map[string]json.RawMessage{key}})
}
