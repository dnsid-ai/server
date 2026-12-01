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
	"context"
	"net/http"
	"strings"
)

// Role is what a Principal may do. There is one tenant, so a role is the
// whole of a principal's authority: RoleAdmin or RoleUser from the token
// authenticator, or none from the anonymous one.
type Role string

// The roles of the token authenticator's two tokens.
const (
	RoleAdmin Role = "admin"
	RoleUser  Role = "user"
)

// Principal is who a request comes from, as the Authenticator established
// it. Every handler under /v2 runs with one in its context.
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

// principalKey is the context key the middleware stores the Principal
// under.
type principalKey struct{}

// PrincipalFrom returns the Principal the auth middleware put in ctx. ok
// is false outside /v2 and /metrics, where no principal is
// established.
func PrincipalFrom(ctx context.Context) (p Principal, ok bool) {
	p, ok = ctx.Value(principalKey{}).(Principal)
	return p, ok
}

// requireAuth guards the part of next under /v2 and the metrics
// route. A request there is passed on with its principal in the context
// or answered 401 in the contract's error shape, and every answer under
// /v2 is marked Cache-Control no-store; a request anywhere else,
// such as health and version, passes through untouched. It wraps the
// whole mux rather than each generated route so that it covers every
// route under the prefix, including the ones an option mounts, and so
// that it runs before the request validator: a request that is both
// unauthenticated and malformed gets 401, not a description of what the
// document expects.
func requireAuth(auth Authenticator, codes ErrorCodes, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !underAPI(r.URL.Path) && r.URL.Path != metricsPath {
			next.ServeHTTP(w, r)
			return
		}
		if underAPI(r.URL.Path) {
			w.Header().Set("Cache-Control", "no-store")
		}
		p, err := auth.Authenticate(r)
		if err != nil {
			codes.responseError(w, r, err)
			return
		}
		if p == nil {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeJSON(w, http.StatusUnauthorized, codes.body(keyUnauthorized,
				"the request carries no credential this server accepts"))
			return
		}
		authed := r.WithContext(context.WithValue(r.Context(), principalKey{}, *p))
		next.ServeHTTP(w, authed)
		// The mux sets the pattern on the request it is given; the request
		// metrics read it from the one they were given.
		r.Pattern = authed.Pattern
	})
}

// underAPI reports whether path is /v2 or below it.
func underAPI(path string) bool {
	return path == apiPrefix || strings.HasPrefix(path, apiPrefix+"/")
}
