package server

import (
	"encoding/json"
	"net/http"
	"net/url"

	"github.com/dnsid-ai/server/registry"
)

// operationalKeyPath is where an agent's operational key JWKS is served on
// the agent's own name: the ku URL of its record. The draft fixes the host,
// not the path; this path is the one dnsid-go's own agents use, and step
// 9.1 left it free on the base host for exactly this.
const operationalKeyPath = "/.well-known/jwks.json"

// operationalKeySet is the JWKS document: one current key, served as the
// agent registered it plus kid and alg (registry.PublishedKey).
type operationalKeySet struct {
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

// agentScheme is the scheme of every URL on an agent's own name: the base
// URL's, so the local profile's http base URL gives http agent URLs a
// local resolver can follow, and https when no base URL is configured,
// which is what the draft requires of a deployed registry.
func agentScheme(baseURL string) string {
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return "https"
	}
	return u.Scheme
}

// operationalKeyURL is the agent's ku URL: the operational key path on the
// agent's own name, never on the base URL's host or port.
func (s *server) operationalKeyURL(fqdn string) string {
	return s.scheme + "://" + fqdn + operationalKeyPath
}

// handleOperationalKey serves the JWKS of the agent the host router found
// for the request's Host. Every stored agent has a key to serve, in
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
	key, err := registry.PublishedKey(agent.OperationalKey)
	if err != nil {
		http.Error(w, "the agent's operational key cannot be published", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, operationalKeySet{Keys: []map[string]json.RawMessage{key}})
}
