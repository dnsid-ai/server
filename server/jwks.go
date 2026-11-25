// Copyright 2026 Known Systems AI, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package server

import (
	"net/http"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"

	"github.com/dnsid-ai/server/registry"
)

// keyDocumentCacheControl lets a relying party cache a key document for
// five minutes, which bounds how long a cache still sees a rotated or
// revoked key.
const keyDocumentCacheControl = "public, max-age=300"

// jwks is a JWK Set document as the draft and RFC 7517 shape it: the
// keys, each as the registry serves it with its kid and alg.
type jwks struct {
	Keys []registry.PublicJWK `json:"keys"`
}

// tombstone is the operational key document of a REVOKED agent: the key
// is withdrawn, with the specification's reason.
type tombstone struct {
	Status string `json:"status"`
	Reason string `json:"reason"`
}

// operationalKeyDocument answers GET /.well-known/jwks.json on an agent's
// host with the agent's operational key as a JWKS holding exactly one
// key, completed with kid and alg at acceptance. A REVOKED agent's host
// answers 410 with a tombstone naming the reason instead, cacheable as
// the key was; every other state keeps serving the key.
func (s *server) operationalKeyDocument(w http.ResponseWriter, r *http.Request) {
	agent, ok := agentFrom(r.Context())
	if !ok {
		s.noDocument(w, r)
		return
	}
	if agent.State == dnsidlog.AgentStateRevoked && r.Method == http.MethodGet {
		w.Header().Set("Cache-Control", keyDocumentCacheControl)
		writeJSON(w, http.StatusGone, tombstone{Status: "revoked", Reason: agent.RevocationReason})
		return
	}
	s.keyDocument(w, r, "operational", agent.OperationalKey.PublicJWK)
}

// entityKeyDocument answers GET /.well-known/dnsid/entity.jwks with the
// entity key as a JWKS holding exactly one key. The entity key is one for
// the whole registry, so the document is the same on every host that
// reaches the API, the entity's among them.
func (s *server) entityKeyDocument(w http.ResponseWriter, r *http.Request) {
	if s.deps.Registry == nil {
		s.codes.responseError(w, r, errNoRegistry)
		return
	}
	s.keyDocument(w, r, "entity", s.deps.Registry.EntityKey())
}

// keyDocument answers a key document holding one key on GET, cacheable
// for five minutes, and any other method 405 in the error shape, naming
// the document as which says.
func (s *server) keyDocument(w http.ResponseWriter, r *http.Request, which string, key registry.PublicJWK) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeJSON(w, http.StatusMethodNotAllowed, s.codes.body(keyMethodNotAllowed,
			"the "+which+" key document is read with GET"))
		return
	}
	w.Header().Set("Cache-Control", keyDocumentCacheControl)
	writeJSON(w, http.StatusOK, jwks{Keys: []registry.PublicJWK{key}})
}
