package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// apiRoutes is every operation of the reference contract under /api/v1,
// as a request that reaches it. It is kept by hand, like the list in
// TestGeneratedRoutes, and is what TestRouteTable checks the table
// against.
var apiRoutes = []struct{ method, path string }{
	{http.MethodPost, "/api/v1/agent"},
	{http.MethodGet, "/api/v1/agent"},
	{http.MethodGet, "/api/v1/agent/a.example/status"},
	{http.MethodPost, "/api/v1/agent/a.example/challenge"},
	{http.MethodPost, "/api/v1/agent/a.example/record"},
	{http.MethodPost, "/api/v1/agent/a.example/signature"},
	{http.MethodGet, "/api/v1/agent/a.example/events"},
	{http.MethodPost, "/api/v1/agent/a.example/revoke"},
	{http.MethodPost, "/api/v1/agent/a.example/cancel"},
	{http.MethodPost, "/api/v1/agent/a.example/retire"},
	{http.MethodPost, "/api/v1/agent/a.example/reject"},
	{http.MethodPost, "/api/v1/agent/a.example/tlog/issuance/prepare"},
	{http.MethodPost, "/api/v1/agent/a.example/tlog/key-rotation/prepare"},
	{http.MethodPost, "/api/v1/agent/a.example/tlog/events"},
	{http.MethodPost, "/api/v1/api-keys"},
	{http.MethodGet, "/api/v1/api-keys"},
	{http.MethodDelete, "/api/v1/api-keys/k1"},
}

// TestRouteTable checks the table and the generated registration agree:
// every operation under /api/v1 resolves to a pattern the table names,
// and every pattern in the table is one the mux registers.
func TestRouteTable(t *testing.T) {
	s := &server{mux: http.NewServeMux()}
	HandlerWithOptions(s, StdHTTPServerOptions{BaseRouter: s.mux})
	seen := map[string]bool{}
	for _, rt := range apiRoutes {
		_, pattern := s.mux.Handler(httptest.NewRequest(rt.method, rt.path, nil))
		if pattern == "" {
			t.Errorf("%s %s is not registered", rt.method, rt.path)
			continue
		}
		if _, ok := routeRoles[pattern]; !ok {
			t.Errorf("%s %s resolves to %q, which routeRoles does not name", rt.method, rt.path, pattern)
		}
		seen[pattern] = true
	}
	for pattern := range routeRoles {
		if !seen[pattern] {
			t.Errorf("routeRoles names %q, which no operation of the document resolves to", pattern)
		}
	}
}

func TestRoleAllows(t *testing.T) {
	tests := []struct {
		role, required Role
		want           bool
	}{
		{RoleAdmin, RoleAdmin, true},
		{RoleAdmin, RoleMember, true},
		{RoleMember, RoleMember, true},
		{RoleMember, RoleAdmin, false},
		{"", RoleMember, false},
		{"root", RoleMember, false},
	}
	for _, tt := range tests {
		if got := tt.role.Allows(tt.required); got != tt.want {
			t.Errorf("Role(%q).Allows(%q) = %v, want %v", tt.role, tt.required, got, tt.want)
		}
	}
	if !RoleAdmin.Valid() || !RoleMember.Valid() || Role("root").Valid() || Role("").Valid() {
		t.Error("Valid does not pick out exactly the two roles")
	}
}

// fixedRole is an Authenticator that gives every request the role.
type fixedRole Role

func (r fixedRole) Authenticate(*http.Request) (*Principal, error) {
	return &Principal{Name: "fixed", Role: Role(r)}, nil
}

// TestRequireRole drives the table through New. A member is refused on
// every admin route with 403 in the error shape and admitted on a member
// route; an admin passes both. An unlisted route mounted under /api/v1
// takes any principal, and nothing outside /api/v1 is touched.
func TestRequireRole(t *testing.T) {
	mounted := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "mounted") })
	newHandler := func(role Role) http.Handler {
		return New(Deps{Authenticator: fixedRole(role), Zone: testZone}, WithHandler("GET /api/v1/mounted", mounted))
	}
	tests := []struct {
		name     string
		role     Role
		method   string
		path     string
		wantCode int
	}{
		{"member on create key", RoleMember, http.MethodPost, "/api/v1/api-keys", http.StatusForbidden},
		{"member on list keys", RoleMember, http.MethodGet, "/api/v1/api-keys", http.StatusForbidden},
		{"member on revoke key", RoleMember, http.MethodDelete, "/api/v1/api-keys/k1", http.StatusForbidden},
		{"member on reject", RoleMember, http.MethodPost, "/api/v1/agent/a.example/reject", http.StatusForbidden},
		{"member on status", RoleMember, http.MethodGet, "/api/v1/agent/a." + testZone + "/status", http.StatusNotFound},
		{"member on mounted route", RoleMember, http.MethodGet, "/api/v1/mounted", http.StatusOK},
		{"member on unknown api path", RoleMember, http.MethodGet, "/api/v1/nothing", http.StatusNotFound},
		{"member on wrong method", RoleMember, http.MethodGet, "/api/v1/api-keys/k1", http.StatusMethodNotAllowed},
		{"admin on list keys", RoleAdmin, http.MethodGet, "/api/v1/api-keys", http.StatusOK},
		{"admin on status", RoleAdmin, http.MethodGet, "/api/v1/agent/a." + testZone + "/status", http.StatusNotFound},
		{"unknown role on status", "root", http.MethodGet, "/api/v1/agent/a." + testZone + "/status", http.StatusForbidden},
		{"member outside the api", RoleMember, http.MethodGet, "/health", http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			newHandler(tt.role).ServeHTTP(rec, httptest.NewRequest(tt.method, tt.path, nil))
			if rec.Code != tt.wantCode {
				t.Fatalf("%s %s as %s = %d, want %d; body %s", tt.method, tt.path, tt.role, rec.Code, tt.wantCode, rec.Body.String())
			}
			if tt.wantCode != http.StatusForbidden {
				return
			}
			var body ErrorResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("decoding %s: %v", rec.Body.String(), err)
			}
			if body.Error != codeForbidden || body.Message == "" {
				t.Fatalf("error = %+v, want code %q and a message", body, codeForbidden)
			}
		})
	}
}
