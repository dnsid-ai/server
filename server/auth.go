package server

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
)

// Role is what a Principal may do. There is one tenant, so a role is the
// whole of a principal's authority. The roles themselves, admin and
// member, land with API keys in slice 6, together with the table naming
// the role each route needs; until then nothing reads the field.
type Role string

// Principal is who a request comes from, as the Authenticator established
// it. Every handler under /api/v1 runs with one in its context.
type Principal struct {
	// Name says who the principal is in a log line: a key's name, or
	// "anonymous". It is not a secret.
	Name string
	// Role is the principal's authority.
	Role Role
}

// Authenticator turns a request into a Principal. It is a replaceable
// part: Anonymous is the one plugin today, and API keys join it in slice
// 6. This package is its only consumer, so it is defined here.
//
// A nil Principal with a nil error means the request carries nothing the
// authenticator accepts, and the server answers 401. An error means the
// authenticator itself failed, such as a store it could not reach, and
// the server answers 500.
type Authenticator interface {
	Authenticate(r *http.Request) (*Principal, error)
}

// Anonymous is the authenticator that accepts every request as the
// principal named "anonymous". It is the plugin selected by
// auth: {name: anonymous} in the configuration file and what the local
// profile runs with. It gives everyone who can reach the server the whole
// of /api/v1, so a deployment selects it only behind something that has
// already decided who can reach the server.
type Anonymous struct{}

// AnonymousConfig is the anonymous block of the configuration file (ADR
// 0003). It has no settings yet; it exists so that a key under the block
// is refused the way every plugin's unknown key is.
type AnonymousConfig struct{}

// ApplyLogger warns on logger that every request is accepted.
func (Anonymous) ApplyLogger(logger *slog.Logger) {
	logger.Warn("auth is anonymous: every request under /api/v1 is accepted without a credential")
}

// Authenticate implements Authenticator.
func (Anonymous) Authenticate(*http.Request) (*Principal, error) {
	return &Principal{Name: "anonymous"}, nil
}

// denyAll is the authenticator a server with none configured runs with:
// no request has a principal, so every /api/v1 request gets 401 while
// health and version still answer. A configuration file with no auth
// block gets it, since a file means a deployment.
type denyAll struct{}

func (denyAll) Authenticate(*http.Request) (*Principal, error) { return nil, nil }

// apiPrefix is the path under which every request needs a principal.
const apiPrefix = "/api/v1"

// principalKey is the context key the middleware stores the Principal
// under.
type principalKey struct{}

// PrincipalFrom returns the Principal the auth middleware put in ctx. ok
// is false outside /api/v1, where no principal is established.
func PrincipalFrom(ctx context.Context) (p Principal, ok bool) {
	p, ok = ctx.Value(principalKey{}).(Principal)
	return p, ok
}

// requireAuth guards the part of next under /api/v1. A request there is
// passed on with its principal in the context or answered 401 in the
// contract's error shape; a request anywhere else, such as health and
// version, passes through untouched. It wraps the whole mux rather than
// each generated route so that it covers every route under the prefix,
// including the ones an option mounts, and so that it runs before the
// request validator: a request that is both unauthenticated and malformed
// gets 401, not a description of what the document expects.
func requireAuth(auth Authenticator, codes ErrorCodes, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !underAPI(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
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
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, *p)))
	})
}

// underAPI reports whether path is /api/v1 or below it.
func underAPI(path string) bool {
	return path == apiPrefix || strings.HasPrefix(path, apiPrefix+"/")
}
