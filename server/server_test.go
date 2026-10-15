package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHealthAndVersion(t *testing.T) {
	srv := httptest.NewServer(New(Deps{}))
	defer srv.Close()

	t.Run("health", func(t *testing.T) {
		resp, err := http.Get(srv.URL + "/health")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
			t.Fatalf("Content-Type = %q, want application/json", ct)
		}
		var body HealthResponse
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if body.Status != "ok" {
			t.Fatalf("status = %q, want ok", body.Status)
		}
	})

	t.Run("version", func(t *testing.T) {
		resp, err := http.Get(srv.URL + "/version")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		var body VersionResponse
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if body.Version == "" {
			t.Fatal("version is empty")
		}
	})

	t.Run("unknown route", func(t *testing.T) {
		resp, err := http.Get(srv.URL + "/nope")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("status = %d, want 404", resp.StatusCode)
		}
	})
}

func TestWithHandler(t *testing.T) {
	extra := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "extra")
	})
	srv := httptest.NewServer(New(Deps{}, WithHandler("GET /extra", extra)))
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/extra")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "extra" {
		t.Fatalf("body = %q, want extra", body)
	}
}

// TestGeneratedRoutes walks every operation in the document that no slice
// has implemented yet and checks it is routed, guarded and answered 501 in
// the error shape, as an admin. A route that later lands drops out of this
// table when its own test takes over.
func TestGeneratedRoutes(t *testing.T) {
	h := New(Deps{Authenticator: Anonymous{}})
	tests := []struct {
		method string
		path   string
	}{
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
		{http.MethodPost, "/oidc/token"},
	}
	for _, tt := range tests {
		t.Run(tt.method+" "+tt.path, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, tt.path, nil)
			req.Header.Set("Idempotency-Key", "k")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusNotImplemented {
				t.Fatalf("status = %d, want 501; body %s", rec.Code, rec.Body.String())
			}
			var body ErrorResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("decoding %s: %v", rec.Body.String(), err)
			}
			if body.Error != codeNotImplemented || body.Message == "" {
				t.Fatalf("error = %+v, want code %q and a message", body, codeNotImplemented)
			}
		})
	}
}

// TestGeneratedRoutesGuarded checks the generated routes sit behind the auth
// middleware like a hand-registered one, and that the open routes do not.
func TestGeneratedRoutesGuarded(t *testing.T) {
	h := New(Deps{})
	tests := []struct {
		method string
		path   string
		want   int
	}{
		{http.MethodPost, "/api/v1/agent", http.StatusUnauthorized},
		{http.MethodGet, "/api/v1/agent/a.example/status", http.StatusUnauthorized},
		{http.MethodGet, "/health", http.StatusOK},
		{http.MethodPost, "/oidc/token", http.StatusNotImplemented},
	}
	for _, tt := range tests {
		t.Run(tt.method+" "+tt.path, func(t *testing.T) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(tt.method, tt.path, nil))
			if rec.Code != tt.want {
				t.Fatalf("status = %d, want %d; body %s", rec.Code, tt.want, rec.Body.String())
			}
		})
	}
}

// TestParamErrors checks that a parameter the generated wrapper cannot bind
// is answered 400 in the error shape before any handler runs.
func TestParamErrors(t *testing.T) {
	h := New(Deps{Authenticator: Anonymous{}})
	tests := []struct {
		name   string
		method string
		path   string
		header map[string]string
	}{
		{"limit is not an integer", http.MethodGet, "/api/v1/agent?limit=ten", nil},
		{"idempotency key missing", http.MethodPost, "/api/v1/agent/a.example/tlog/issuance/prepare", nil},
		{"idempotency key repeated", http.MethodPost, "/api/v1/agent/a.example/tlog/events", map[string]string{"Idempotency-Key": "a"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, tt.path, nil)
			for k, v := range tt.header {
				req.Header.Add(k, v)
				req.Header.Add(k, v)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400; body %s", rec.Code, rec.Body.String())
			}
			var body ErrorResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("decoding %s: %v", rec.Body.String(), err)
			}
			if body.Error != codeInvalidRequest || body.Message == "" {
				t.Fatalf("error = %+v, want code %q and a message", body, codeInvalidRequest)
			}
		})
	}
}

// TestParamErrorKinds pins that the wrapper's error types are the ones the
// error handler is written for, so a generator upgrade that renames them
// fails here rather than silently answering 400 for something else.
func TestParamErrorKinds(t *testing.T) {
	for _, err := range []error{
		&RequiredParamError{ParamName: "limit"},
		&InvalidParamFormatError{ParamName: "limit", Err: errors.New("x")},
		&TooManyValuesForParamError{ParamName: "Idempotency-Key", Count: 2},
		&UnmarshalingParamError{ParamName: "limit", Err: errors.New("x")},
	} {
		if !paramError(err) {
			t.Errorf("%T is not recognised as a parameter error", err)
		}
	}
	if paramError(errors.New("other")) {
		t.Error("an unrelated error is recognised as a parameter error")
	}
}
