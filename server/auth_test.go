package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// failingAuthenticator is an Authenticator whose own machinery breaks.
type failingAuthenticator struct{}

func (failingAuthenticator) Authenticate(*http.Request) (*Principal, error) {
	return nil, errors.New("key store unavailable")
}

// TestRequireAuth drives the middleware with a stub handler that records
// the principal it was given.
func TestRequireAuth(t *testing.T) {
	tests := []struct {
		name          string
		auth          Authenticator
		path          string
		wantCode      int
		wantErrCode   string
		wantReached   bool
		wantPrincipal Principal
		wantFound     bool
	}{
		{"anonymous reaches the handler as admin", Anonymous{}, "/api/v1/agent", http.StatusOK, "", true, Principal{Name: "anonymous", Role: RoleAdmin}, true},
		{"api root itself is guarded", denyAll{}, "/api/v1", http.StatusUnauthorized, codeUnauthenticated, false, Principal{}, false},
		{"nobody authenticated is 401", denyAll{}, "/api/v1/agent", http.StatusUnauthorized, codeUnauthenticated, false, Principal{}, false},
		{"authenticator failure is 500", failingAuthenticator{}, "/api/v1/agent", http.StatusInternalServerError, codeInternal, false, Principal{}, false},
		{"outside the api passes through without a principal", denyAll{}, "/health", http.StatusOK, "", true, Principal{}, false},
		{"a look-alike prefix is outside the api", denyAll{}, "/api/v10/agent", http.StatusOK, "", true, Principal{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var reached, found bool
			var got Principal
			stub := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reached = true
				got, found = PrincipalFrom(r.Context())
				w.WriteHeader(http.StatusOK)
			})
			h := requireAuth(tt.auth, stub)

			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tt.path, nil))

			if rec.Code != tt.wantCode {
				t.Fatalf("status = %d, want %d (body %s)", rec.Code, tt.wantCode, rec.Body.String())
			}
			if reached != tt.wantReached {
				t.Fatalf("handler reached = %v, want %v", reached, tt.wantReached)
			}
			if got != tt.wantPrincipal || found != tt.wantFound {
				t.Fatalf("principal = %+v found %v, want %+v found %v", got, found, tt.wantPrincipal, tt.wantFound)
			}
			if tt.wantErrCode == "" {
				return
			}
			var body errorResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("decoding error body %q: %v", rec.Body.String(), err)
			}
			if body.Error != tt.wantErrCode || body.Message == "" {
				t.Fatalf("error body = %+v, want code %q and a message", body, tt.wantErrCode)
			}
			if tt.wantCode == http.StatusUnauthorized && rec.Header().Get("WWW-Authenticate") == "" {
				t.Fatal("401 without a WWW-Authenticate header")
			}
		})
	}
}

// TestAPIRequiresPrincipal checks the middleware is in front of the whole
// of /api/v1 through New, including a handler mounted there with
// WithHandler, and in front of nothing else.
func TestAPIRequiresPrincipal(t *testing.T) {
	mounted := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ := PrincipalFrom(r.Context())
		_, _ = io.WriteString(w, "hello "+p.Name)
	})
	tests := []struct {
		name     string
		deps     Deps
		path     string
		wantCode int
		wantBody string
	}{
		{"no authenticator, mounted api route", Deps{}, "/api/v1/whoami", http.StatusUnauthorized, ""},
		{"no authenticator, unknown api path", Deps{}, "/api/v1/agent/a.example.test/status", http.StatusUnauthorized, ""},
		{"no authenticator, health", Deps{}, "/health", http.StatusOK, ""},
		{"anonymous, mounted api route sees the principal", Deps{Authenticator: Anonymous{}}, "/api/v1/whoami", http.StatusOK, "hello anonymous"},
		{"anonymous, unknown api path", Deps{Authenticator: Anonymous{}}, "/api/v1/nothing-here", http.StatusNotFound, ""},
		{"anonymous, health", Deps{Authenticator: Anonymous{}}, "/health", http.StatusOK, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := New(tt.deps, WithHandler("GET /api/v1/whoami", mounted))
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tt.path, nil))
			if rec.Code != tt.wantCode {
				t.Fatalf("GET %s = %d, want %d (body %s)", tt.path, rec.Code, tt.wantCode, rec.Body.String())
			}
			if tt.wantBody != "" && rec.Body.String() != tt.wantBody {
				t.Fatalf("GET %s body = %q, want %q", tt.path, rec.Body.String(), tt.wantBody)
			}
		})
	}
}

func TestPrincipalFromEmptyContext(t *testing.T) {
	if _, ok := PrincipalFrom(t.Context()); ok {
		t.Fatal("PrincipalFrom found a principal in an empty context")
	}
}
