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
// whole of a principal's authority: RoleAdmin reaches every route and
// RoleUser every route that does not need admin (see routeRoles).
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

// roleExtension is the member of an operation in api/openapi.yaml that
// names a role other than user, such as "x-dnsid-role: admin".
const roleExtension = "x-dnsid-role"

// routeRoles returns the role each route behind the authenticator needs,
// by its ServeMux pattern: each /v2 operation of spec as its roleExtension
// names it, user when it names none, and user for the routes outside the
// document. It returns an error for a roleExtension that is not admin or
// user.
func routeRoles(spec *openapi3.T) (map[string]Role, error) {
	roles := map[string]Role{apiPrefix: RoleUser, apiPrefix + "/": RoleUser, "GET " + metricsPath: RoleUser}
	for path, item := range spec.Paths.Map() {
		if !underAPI(path) {
			continue
		}
		for method, op := range item.Operations() {
			role := RoleUser
			if v, ok := op.Extensions[roleExtension]; ok {
				s, _ := v.(string)
				if role = Role(s); role != RoleAdmin && role != RoleUser {
					return nil, fmt.Errorf("%s %s: %s %v is neither admin nor user", method, path, roleExtension, v)
				}
			}
			roles[method+" "+path] = role
		}
	}
	return roles, nil
}

// allows reports whether a principal with role may use a route that
// needs need. Admin may use every route.
func (role Role) allows(need Role) bool {
	return role == RoleAdmin || (role == RoleUser && need == RoleUser)
}

// requireAuth answers a request under /v2 or to /metrics 401 without a
// principal, 403 forbidden when its role does not allow the one roles names
// for the matched route (admin when unnamed), and marks every answer under
// /v2 no-store; a request the mux matches to no route goes on to its 404 or
// 405. It runs before the request validator, so a request both refused and
// malformed gets the refusal.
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
		if !ok && pattern != "" {
			need = RoleAdmin
		}
		if need != "" && !p.Role.allows(need) {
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
