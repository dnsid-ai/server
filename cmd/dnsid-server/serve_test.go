package main

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestServeRejectsUnknownStore(t *testing.T) {
	for _, store := range []string{"postgres", "sqlite"} {
		err := serve(context.Background(), serveConfig{listen: "127.0.0.1:0", store: store})
		assert.Errorf(t, err, "store=%s: serve returned nil", store)
	}
}

func TestServeStopsOnContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, serveConfig{listen: "127.0.0.1:0", store: storeMemory}) }()
	cancel()
	assert.NoError(t, <-done, "serve after cancel")
}
