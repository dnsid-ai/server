package server

import "net/http"

// routeRoles is the route table: the role each operation of the reference
// contract needs, keyed by the ServeMux pattern it is registered under.
// Every operation under /api/v1 is listed, and TestRouteTable fails when
// one is not, so adding an operation to the document means choosing its
// role here. A route mounted with WithHandler that is not listed needs
// any principal, which is what RoleMember means.
var routeRoles = map[string]Role{
	// Agents: what a member operates.
	"POST /api/v1/agent":                                  RoleMember,
	"GET /api/v1/agent":                                   RoleMember,
	"GET /api/v1/agent/{fqdn}/status":                     RoleMember,
	"POST /api/v1/agent/{fqdn}/challenge":                 RoleMember,
	"POST /api/v1/agent/{fqdn}/record":                    RoleMember,
	"POST /api/v1/agent/{fqdn}/signature":                 RoleMember,
	"GET /api/v1/agent/{fqdn}/events":                     RoleMember,
	"POST /api/v1/agent/{fqdn}/revoke":                    RoleMember,
	"POST /api/v1/agent/{fqdn}/cancel":                    RoleMember,
	"POST /api/v1/agent/{fqdn}/retire":                    RoleMember,
	"POST /api/v1/agent/{fqdn}/tlog/issuance/prepare":     RoleMember,
	"POST /api/v1/agent/{fqdn}/tlog/key-rotation/prepare": RoleMember,
	"POST /api/v1/agent/{fqdn}/tlog/events":               RoleMember,

	// Administration: keys and the rejection of a registration.
	"POST /api/v1/agent/{fqdn}/reject": RoleAdmin,
	"POST /api/v1/api-keys":            RoleAdmin,
	"GET /api/v1/api-keys":             RoleAdmin,
	"DELETE /api/v1/api-keys/{id}":     RoleAdmin,
}

// requireRole wraps the mux and enforces the route table on the part of
// it under /api/v1. The request's pattern is looked up on the mux without
// serving it, and a principal whose role does not allow the role the
// table names is answered 403 in the error shape. It runs inside
// requireAuth, so the principal is already in the context. A request that
// matches no pattern is passed on for the mux to answer 404 or 405.
func requireRole(mux *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !underAPI(r.URL.Path) {
			mux.ServeHTTP(w, r)
			return
		}
		_, pattern := mux.Handler(r)
		required, listed := routeRoles[pattern]
		if !listed {
			required = RoleMember
		}
		p, _ := PrincipalFrom(r.Context())
		if !p.Role.Allows(required) {
			writeError(w, http.StatusForbidden, codeForbidden, r.Method+" "+r.URL.Path+" needs the "+string(required)+" role")
			return
		}
		mux.ServeHTTP(w, r)
	})
}
