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
	"fmt"
	"net/http"
)

// tlsAskPath is the ask route: the certificate manager asks it whether to
// request a certificate for a name (ADR 0010). It is this server's own route, not
// part of the contract.
const tlsAskPath = "/tls-ask"

// tlsAsk answers GET /tls-ask?domain=<name> 200 with no body when the
// registry allows a certificate for name, an ACTIVE agent's or one of the
// fixed hosts, and 404 not_found for any other name or none. It answers
// other methods 405, and a registry that cannot answer 500, which the
// certificate manager also takes as a refusal.
func (s *server) tlsAsk(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeJSON(w, http.StatusMethodNotAllowed, apiError(codeMethodNotAllowed, "the ask route is read with GET"))
		return
	}
	if s.deps.Registry == nil {
		s.errs.responseError(w, r, errNoRegistry)
		return
	}
	domain := r.URL.Query().Get("domain")
	allowed, err := s.deps.Registry.AllowsCertificate(r.Context(), domain)
	switch {
	case err != nil:
		s.errs.responseError(w, r, err)
	case allowed:
		w.WriteHeader(http.StatusOK)
	default:
		writeJSON(w, http.StatusNotFound, apiError(codeNotFound, fmt.Sprintf("no certificate is allowed for %q", domain)))
	}
}
