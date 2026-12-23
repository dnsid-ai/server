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

// entityKeyCacheControl lets a cache keep the entity key document for
// five minutes, this server's own bound on how long a replaced entity key
// is still seen. An agent's key document follows its state instead.
const entityKeyCacheControl = "public, max-age=300"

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
// key, completed with kid and alg at acceptance, with the status
// document's Cache-Control. A REVOKED agent's host answers 410 with a
// tombstone naming the reason instead; every other state keeps serving
// the key.
func (s *server) operationalKeyDocument(w http.ResponseWriter, r *http.Request) {
	agent, ok := agentFrom(r.Context())
	if !ok {
		s.noDocument(w, r)
		return
	}
	cacheControl := statusCacheControl(agent.State)
	if agent.State == dnsidlog.AgentStateRevoked && r.Method == http.MethodGet {
		w.Header().Set("Cache-Control", cacheControl)
		writeJSON(w, http.StatusGone, tombstone{Status: "revoked", Reason: agent.RevocationReason})
		return
	}
	s.keyDocument(w, r, "operational", cacheControl, agent.OperationalKey.PublicJWK)
}

// entityKeyDocument answers GET /.well-known/dnsid/entity.jwks with the
// entity key as a JWKS holding exactly one key. The entity key is one for
// the whole registry, so the document is the same on every host that
// reaches the API, the entity's among them.
func (s *server) entityKeyDocument(w http.ResponseWriter, r *http.Request) {
	if s.deps.Registry == nil {
		s.errs.responseError(w, r, errNoRegistry)
		return
	}
	s.keyDocument(w, r, "entity", entityKeyCacheControl, s.deps.Registry.EntityKey())
}

// keyDocument answers a key document holding one key on GET with
// cacheControl, and any other method 405 in the error shape, naming the
// document as which says.
func (s *server) keyDocument(w http.ResponseWriter, r *http.Request, which, cacheControl string, key registry.PublicJWK) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeJSON(w, http.StatusMethodNotAllowed, apiError(codeMethodNotAllowed,
			"the "+which+" key document is read with GET"))
		return
	}
	w.Header().Set("Cache-Control", cacheControl)
	writeJSON(w, http.StatusOK, jwks{Keys: []registry.PublicJWK{key}})
}
