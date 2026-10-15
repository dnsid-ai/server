package main

import (
	"context"
	"testing"
)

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
