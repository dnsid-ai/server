package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHealthAndVersion(t *testing.T) {
	srv := httptest.NewServer(newRouter())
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
		var body healthResponse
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
		var body versionResponse
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if body.Version == "" {
			t.Fatal("version is empty")
		}
	})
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
