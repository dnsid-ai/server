package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dnsid-ai/server/server"
)

// TestDepsAuthenticator checks the flag that decides who may call the API:
// without it nobody can, with it everybody can.
func TestDepsAuthenticator(t *testing.T) {
	tests := []struct {
		name string
		cfg  serveConfig
		want int
	}{
		{"default refuses the API", serveConfig{store: storeMemory}, http.StatusUnauthorized},
		{"anonymous lets the request through", serveConfig{store: storeMemory, allowInsecureAnonymous: true}, http.StatusNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := server.New(deps(tt.cfg))
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/nothing-here", nil))
			if rec.Code != tt.want {
				t.Fatalf("status = %d, want %d", rec.Code, tt.want)
			}
		})
	}
}

func TestServeRejectsUnknownStore(t *testing.T) {
	for _, store := range []string{"postgres", "sqlite"} {
		err := serve(context.Background(), serveConfig{listen: "127.0.0.1:0", store: store})
		if err == nil {
			t.Fatalf("store=%s: serve returned nil, want an error", store)
		}
	}
}

func TestServeStopsOnContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, serveConfig{listen: "127.0.0.1:0", store: storeMemory}) }()
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("serve returned %v after cancel, want nil", err)
	}
}
