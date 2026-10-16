package main

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/config"
)

// freeAddr returns a loopback address nothing is listening on.
func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())
	return addr
}

// waitHealthy polls /health on addr until it answers 200 or the deadline
// passes.
func waitHealthy(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get("http://" + addr + "/health")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s did not answer /health in time", addr)
}

func writeConfig(t *testing.T, doc string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "dnsid.yaml")
	require.NoError(t, os.WriteFile(path, []byte(doc), 0o600))
	return path
}

func TestServeRejectsUnknownStore(t *testing.T) {
	file := localProfile()
	file.Store = config.Plugin{Name: "postgres"}
	err := serve(context.Background(), file)
	require.Error(t, err)
	assert.Equal(t, `unknown store.name "postgres" (known: sqlite)`, err.Error())
}

func TestServeRejectsUnknownStoreField(t *testing.T) {
	file := localProfile()
	file.Store.Config = map[string]any{"paht": ":memory:"}
	err := serve(context.Background(), file)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "field paht not found")
}

func TestServeStopsOnContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	file := localProfile()
	file.Listen = "127.0.0.1:0"
	done := make(chan error, 1)
	go func() { done <- serve(ctx, file) }()
	cancel()
	assert.NoError(t, <-done, "serve after cancel")
}

// TestServeWithoutFile runs the command with no file: the local profile
// answers health.
func TestServeWithoutFile(t *testing.T) {
	addr := freeAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- newApp().Run(ctx, []string{"dnsid-server", "serve", "--listen", addr})
	}()
	waitHealthy(t, addr)
	cancel()
	require.NoError(t, <-done)
}

// TestServeWithSQLiteFile runs the command with a file selecting the
// sqlite block on a path: health answers and the database file exists.
func TestServeWithSQLiteFile(t *testing.T) {
	data := t.TempDir()
	addr := freeAddr(t)
	dbPath := filepath.Join(data, "registry.db")
	t.Setenv("DNSID_TEST_DATA", data)
	path := writeConfig(t, `
listen: `+addr+`
data: ${DNSID_TEST_DATA}
store:
  name: sqlite
  config:
    path: ${DNSID_TEST_DATA}/registry.db
`)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- newApp().Run(ctx, []string{"dnsid-server", "serve", "--config", path})
	}()
	waitHealthy(t, addr)
	cancel()
	require.NoError(t, <-done)
	assert.FileExists(t, dbPath)
}

// TestSQLitePathDefaultsUnderData checks that a sqlite block without a
// path opens the database under the file's data directory, and that
// --listen overrides the file's listen.
func TestSQLitePathDefaultsUnderData(t *testing.T) {
	data := t.TempDir()
	addr := freeAddr(t)
	path := writeConfig(t, "listen: 127.0.0.1:1\ndata: "+data+"\nstore:\n  name: sqlite\n")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- newApp().Run(ctx, []string{"dnsid-server", "serve", "--config", path, "--listen", addr})
	}()
	waitHealthy(t, addr)
	cancel()
	require.NoError(t, <-done)
	assert.FileExists(t, filepath.Join(data, sqliteFile))
}

// TestUnknownStoreNameFromFile is the done-when check: an unknown
// store.name in the file fails the command with the known names listed.
func TestUnknownStoreNameFromFile(t *testing.T) {
	path := writeConfig(t, "store:\n  name: postgres\n")
	err := newApp().Run(context.Background(), []string{"dnsid-server", "serve", "--config", path})
	require.Error(t, err)
	assert.Equal(t, `unknown store.name "postgres" (known: sqlite)`, err.Error())
}

func TestUnknownTopLevelFieldFromFile(t *testing.T) {
	path := writeConfig(t, "listen: :8080\nstore_name: sqlite\n")
	err := newApp().Run(context.Background(), []string{"dnsid-server", "serve", "--config", path})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "field store_name not found")
}
