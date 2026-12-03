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
	"strings"

	"github.com/getkin/kin-openapi/openapi3"
)

// Role is what a Principal may do. There is one tenant, so a role is the
// whole of a principal's authority, checked against the route's role in
// routeRoles: RoleAdmin reaches every route and RoleUser every route that
// does not need admin.
type Role string

// The roles of the token authenticator's two tokens.
const (
	RoleAdmin Role = "admin"
	RoleUser  Role = "user"
)

// Principal is who a request comes from, as the Authenticator established
// it.
type Principal struct {
	// Name says who the principal is in a log line, such as "admin" or
	// "anonymous". It is not a secret.
	Name string
	// Role is the principal's authority.
	Role Role
}

// Authenticator turns a request into a Principal. It is a replaceable
// part whose plugins are in components/auth/anonymous and
// components/auth/token. This package is its only consumer, so it is
// defined here.
//
// A nil Principal with a nil error means the request carries nothing the
// authenticator accepts, and the server answers 401. An error means the
// authenticator itself failed, such as a store it could not reach, and
// the server answers 500.
type Authenticator interface {
	Authenticate(r *http.Request) (*Principal, error)
}

// denyAll is the authenticator a server with none configured runs with:
// no request has a principal, so every /v2 and /metrics request gets
// 401 while health and version still answer. A configuration file with no auth
// block gets it, since a file means a deployment.
type denyAll struct{}

func (denyAll) Authenticate(*http.Request) (*Principal, error) { return nil, nil }

// apiPrefix is the path under which every request needs a principal.
const apiPrefix = "/v2"

// routeRoles is the role each route behind the authenticator needs, by
// its ServeMux pattern. New panics unless it names every /v2 operation of
// the contract.
var routeRoles = map[string]Role{
	"GET /v2/agent":                              RoleUser,
	"POST /v2/agent":                             RoleUser,
	"GET /v2/agent/{fqdn}/status":                RoleUser,
	"POST /v2/agent/{fqdn}/revoke":               RoleUser,
	"POST /v2/agent/{fqdn}/cancel":               RoleUser,
	"POST /v2/agent/{fqdn}/retire":               RoleUser,
	"GET /v2/agent/{fqdn}/prepare/issuance":      RoleUser,
	"POST /v2/agent/{fqdn}/prepare/key-rotation": RoleUser,
	"POST /v2/agent/{fqdn}/events":               RoleUser,
	apiPrefix:                                    RoleUser,
	apiPrefix + "/":                              RoleUser,
	"GET " + metricsPath:                         RoleUser,
}

// checkRoles returns an error unless roles names every /v2 operation of
// spec and each entry with a method under /v2 is one of them.
func checkRoles(spec *openapi3.T, roles map[string]Role) error {
	operations := map[string]bool{}
	for path, item := range spec.Paths.Map() {
		if !underAPI(path) {
			continue
		}
		for method := range item.Operations() {
			pattern := method + " " + path
			operations[pattern] = true
			if _, ok := roles[pattern]; !ok {
				return fmt.Errorf("no role for the contract route %s", pattern)
			}
		}
	}
	for pattern := range roles {
		if method, path, ok := strings.Cut(pattern, " "); ok && underAPI(path) && !operations[pattern] {
			return fmt.Errorf("a role for %s %s, which the contract does not define", method, path)
		}
	}
	return nil
}

// allows reports whether a principal with role may use a route that
// needs need. Admin may use every route.
func (role Role) allows(need Role) bool {
	return role == RoleAdmin || (role == RoleUser && need == RoleUser)
}

// requireAuth answers a request under /v2 or to /metrics 401 without a
// principal and 403 forbidden when the principal's role does not allow the
// role roles names for its route (admin for a route it does not name), and
// marks every answer under /v2 no-store. It runs before the request
// validator, so a request both refused and malformed gets the refusal.
func requireAuth(auth Authenticator, roles map[string]Role, errs errorLog, mux *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !underAPI(r.URL.Path) && r.URL.Path != metricsPath {
			mux.ServeHTTP(w, r)
			return
		}
		if underAPI(r.URL.Path) {
			w.Header().Set("Cache-Control", "no-store")
		}
		p, err := auth.Authenticate(r)
		if err != nil {
			errs.responseError(w, r, err)
			return
		}
		if p == nil {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeJSON(w, http.StatusUnauthorized, apiError(codeUnauthorized,
				"the request carries no credential this server accepts"))
			return
		}
		_, pattern := mux.Handler(r)
		need, ok := roles[pattern]
		if !ok {
			need = RoleAdmin
		}
		if !p.Role.allows(need) {
			writeJSON(w, http.StatusForbidden, apiError(codeForbidden,
				fmt.Sprintf("%s %s needs the %s role", r.Method, r.URL.Path, need)))
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// underAPI reports whether path is /v2 or below it.
func underAPI(path string) bool {
	return path == apiPrefix || strings.HasPrefix(path, apiPrefix+"/")
}
