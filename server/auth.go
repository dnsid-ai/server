package server

import (
	"context"
	"net/http"
	"strings"
)

// Role is what a Principal may do. The route table in routes.go names the
// role each operation needs, and requireRole enforces it.
type Role string

// The roles. There is one tenant, so a role is the whole of a principal's
// authority.
const (
	// RoleAdmin may call every route, including key management.
	RoleAdmin Role = "admin"
	// RoleMember may operate agents but not manage keys or other members.
	RoleMember Role = "member"
)

// Valid reports whether r is one of the two roles.
func (r Role) Valid() bool { return r == RoleAdmin || r == RoleMember }

// Allows reports whether a principal with role r may call an operation
// that needs the required role: an admin may call everything, a member
// what members may. A role that is neither allows nothing.
func (r Role) Allows(required Role) bool {
	switch r {
	case RoleAdmin:
		return true
	case RoleMember:
		return required == RoleMember
	default:
		return false
	}
}

// Principal is who a request comes from, as an Authenticator established it.
type Principal struct {
	// Name identifies the principal in logs. It is not a secret and not
	// unique in any guaranteed way.
	Name string
	// Role is the principal's authority.
	Role Role
}

// Authenticator turns a request into a Principal. It is the seam for API
// keys, OIDC or anything else an operator fronts the server with; this
// package is its only consumer, so it is defined here.
//
// A nil Principal with a nil error means the request carries nothing the
// authenticator recognises, and the server answers 401. An error means the
// authenticator itself failed, and the server answers 500.
type Authenticator interface {
	Authenticate(r *http.Request) (*Principal, error)
}

// Anonymous is the Authenticator that makes every request an admin. It is
// what --allow-insecure-anonymous enables for the local profile, and it is
// only safe behind something that has already decided who can reach the
// server.
type Anonymous struct{}

// Authenticate implements Authenticator.
func (Anonymous) Authenticate(*http.Request) (*Principal, error) {
	return &Principal{Name: "anonymous", Role: RoleAdmin}, nil
}

// denyAll is the Authenticator a server with none configured gets: nobody
// is authenticated, so the whole of /api/v1 answers 401.
type denyAll struct{}

func (denyAll) Authenticate(*http.Request) (*Principal, error) { return nil, nil }

// apiPrefix is the path under which every request needs a principal.
const apiPrefix = "/api/v1"

// principalKey is the context key the middleware stores the Principal under.
type principalKey struct{}

// PrincipalFrom returns the Principal the auth middleware attached to the
// request, and false when there is none, which only happens on a route
// outside /api/v1.
func PrincipalFrom(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(*Principal)
	if !ok || p == nil {
		return Principal{}, false
	}
	return *p, true
}

// requireAuth wraps the whole handler and guards the part of it under
// /api/v1: a request there is passed on with the principal in its context
// or answered 401 with the error shape; a request anywhere else passes
// through untouched. It sits outside the mux rather than on each route so
// it covers routes however they are registered, by hand or generated.
func requireAuth(auth Authenticator, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !underAPI(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		p, err := auth.Authenticate(r)
		if err != nil {
			writeError(w, http.StatusInternalServerError, codeInternal, "authentication failed: "+err.Error())
			return
		}
		if p == nil {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeError(w, http.StatusUnauthorized, codeUnauthenticated, "the request carries no credentials this server accepts")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, p)))
	})
}

// underAPI reports whether path is /api/v1 or below it.
func underAPI(path string) bool {
	return path == apiPrefix || strings.HasPrefix(path, apiPrefix+"/")
}
