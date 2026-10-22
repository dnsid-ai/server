package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/config"
	"github.com/dnsid-ai/server/server/generated"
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

// getAPI makes a GET to a route under /api/v1 on addr and returns the
// status and the error body the server answered with.
func getAPI(t *testing.T, addr, path string) (int, generated.ErrorResponse) {
	t.Helper()
	resp, err := http.Get("http://" + addr + path)
	require.NoError(t, err)
	defer resp.Body.Close()
	var body generated.ErrorResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	return resp.StatusCode, body
}

// captureLog routes the standard logger to a buffer for the test.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return &buf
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

func TestServeRejectsUnknownAuthenticator(t *testing.T) {
	file := localProfile()
	file.Auth = config.Plugin{Name: "oidc"}
	err := serve(context.Background(), file)
	require.Error(t, err)
	assert.Equal(t, `unknown auth.name "oidc" (known: anonymous)`, err.Error())
}

func TestServeRejectsUnknownAuthField(t *testing.T) {
	file := localProfile()
	file.Auth.Config = map[string]any{"bootstrap_key": "x"}
	err := serve(context.Background(), file)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "field bootstrap_key not found")
}

func TestServeRejectsAuthConfigWithoutName(t *testing.T) {
	file := localProfile()
	file.Auth = config.Plugin{Config: map[string]any{"bootstrap_key": "x"}}
	err := serve(context.Background(), file)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "auth.name")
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

// createAgent registers a managed agent with a fresh key through the
// running server and returns the status, the decoded answer and the key
// provider, which answers the challenge.
func createAgent(t *testing.T, addr string) (int, generated.CreatedAgent, *dnsid.LocalKeyProvider) {
	t.Helper()
	keys := dnsid.GenerateEd25519KeyProvider()
	key, err := json.Marshal(keys.JWK())
	require.NoError(t, err)
	resp, err := http.Post("http://"+addr+"/api/v1/agent", "application/json",
		strings.NewReader(`{"managed":true,"public_key":`+string(key)+`}`))
	require.NoError(t, err)
	defer resp.Body.Close()
	var created generated.CreatedAgent
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&created))
	return resp.StatusCode, created, keys
}

// answerChallenge signs nonce with keys and posts it to the challenge
// route of the agent at fqdn through the running server, returning the
// status.
func answerChallenge(t *testing.T, addr, fqdn, nonce string, keys *dnsid.LocalKeyProvider) int {
	t.Helper()
	sig, err := keys.Sign([]byte(nonce))
	require.NoError(t, err)
	body, err := json.Marshal(map[string]string{"nonce": nonce, "signature": base64.RawURLEncoding.EncodeToString(sig.Signature)})
	require.NoError(t, err)
	resp, err := http.Post("http://"+addr+"/api/v1/agent/"+fqdn+"/challenge", "application/json", bytes.NewReader(body))
	require.NoError(t, err)
	resp.Body.Close()
	return resp.StatusCode
}

// getStatus fetches the status of the agent at fqdn through the running
// server and returns the status code and the decoded answer.
func getStatus(t *testing.T, addr, fqdn string) (int, generated.AgentDetail) {
	t.Helper()
	resp, err := http.Get("http://" + addr + "/api/v1/agent/" + url.PathEscape(fqdn) + "/status")
	require.NoError(t, err)
	defer resp.Body.Close()
	var detail generated.AgentDetail
	// An assert, not a require: the caller stops the server before it
	// checks anything, like the other helpers here. Without this check an
	// error body decodes into an empty detail and nothing says so.
	if !assert.Equal(t, http.StatusOK, resp.StatusCode, "GET status of %s", fqdn) {
		return resp.StatusCode, detail
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&detail))
	return resp.StatusCode, detail
}

// TestServeWithoutFile runs the command with no file: the local profile
// answers health, its anonymous authenticator lets a request reach the
// contract's stub, with the warning logged at start, and an agent can be
// registered under the local zone without choosing one, read back with
// its challenge, and made ACTIVE by answering it.
func TestServeWithoutFile(t *testing.T) {
	logs := captureLog(t)
	addr := freeAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- newApp().Run(ctx, []string{"dnsid-server", "serve", "--listen", addr})
	}()
	waitHealthy(t, addr)
	status, body := getAPI(t, addr, "/api/v1/agent/agent.example.com/events")
	createStatus, created, keys := createAgent(t, addr)
	detailStatus, detail := getStatus(t, addr, created.Domain)
	var answered, replayed, activeStatus int
	var active generated.AgentDetail
	if detail.Challenge != nil {
		answered = answerChallenge(t, addr, created.Domain, *detail.Challenge, keys)
		replayed = answerChallenge(t, addr, created.Domain, *detail.Challenge, keys)
		activeStatus, active = getStatus(t, addr, created.Domain)
	}
	cancel()
	require.NoError(t, <-done)
	assert.Equal(t, http.StatusNotImplemented, status)
	assert.Equal(t, "not_implemented", body.Error)
	assert.Equal(t, http.StatusCreated, createStatus)
	assert.True(t, strings.HasSuffix(created.Domain, "."+localZone), "domain %q is not under the local zone", created.Domain)
	assert.Equal(t, generated.RegistryStatusVERIFICATION, created.Status)
	assert.Equal(t, "http://"+addr+"/api/v1/agent/"+created.Domain+"/status", created.StatusUrl)
	assert.Equal(t, http.StatusOK, detailStatus)
	assert.Equal(t, created.Id, detail.Id)
	assert.Equal(t, generated.RegistryStatusVERIFICATION, detail.Status)
	require.NotNil(t, detail.ProtocolStatus)
	assert.Equal(t, generated.ProtocolStatusPROVISIONING, detail.ProtocolStatus.State)
	require.NotNil(t, detail.Challenge)
	assert.Equal(t, http.StatusAccepted, answered, "the right answer")
	assert.Equal(t, http.StatusAccepted, replayed, "the same answer again is accepted again")
	assert.Equal(t, http.StatusOK, activeStatus)
	assert.Equal(t, generated.RegistryStatusREADY, active.Status)
	require.NotNil(t, active.ProtocolStatus)
	assert.Equal(t, generated.ProtocolStatusACTIVE, active.ProtocolStatus.State)
	assert.Nil(t, active.Challenge)
	assert.Contains(t, logs.String(), "WARNING")
	assert.Contains(t, logs.String(), "anonymous")
	assert.Contains(t, logs.String(), "zone=test entity=test")
}

// TestServeRejectsFileWithoutZone is the deployment half: a file with no
// zone fails the start naming the field.
func TestServeRejectsFileWithoutZone(t *testing.T) {
	path := writeConfig(t, "data: "+t.TempDir()+"\n")
	err := newApp().Run(context.Background(), []string{"dnsid-server", "serve", "--config", path})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "zone is required")
}

// TestServeRejectsInvalidZone checks that a zone that is not a DNS name
// fails the start.
func TestServeRejectsInvalidZone(t *testing.T) {
	file := localProfile()
	file.Zone = "not a zone"
	err := serve(context.Background(), file)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "zone")
}

// TestServeWithFileRefusesAPIWithoutAuth is the done-when check of step
// 2.1: a file with no auth block serves health but answers 401 on every
// /api/v1 request, in the contract's error shape, and logs no warning.
func TestServeWithFileRefusesAPIWithoutAuth(t *testing.T) {
	logs := captureLog(t)
	addr := freeAddr(t)
	path := writeConfig(t, "listen: "+addr+"\ndata: "+t.TempDir()+"\nzone: agents.example.test\n")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- newApp().Run(ctx, []string{"dnsid-server", "serve", "--config", path})
	}()
	waitHealthy(t, addr)
	status, body := getAPI(t, addr, "/api/v1/agent/agent.example.com/events")
	cancel()
	require.NoError(t, <-done)
	assert.Equal(t, http.StatusUnauthorized, status)
	assert.Equal(t, "unauthorized", body.Error)
	assert.NotEmpty(t, body.Message)
	assert.NotContains(t, logs.String(), "WARNING")
}

// TestServeWithAnonymousFile is the other half: a file selecting the
// anonymous authenticator lets the request reach the stub and warns, and
// an agent registers under the file's zone with the file's entity.
func TestServeWithAnonymousFile(t *testing.T) {
	logs := captureLog(t)
	addr := freeAddr(t)
	path := writeConfig(t, "listen: "+addr+"\ndata: "+t.TempDir()+"\nzone: Agents.Example.Test\nentity: example.test\nauth:\n  name: anonymous\n")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- newApp().Run(ctx, []string{"dnsid-server", "serve", "--config", path})
	}()
	waitHealthy(t, addr)
	status, body := getAPI(t, addr, "/api/v1/agent/agent.example.com/events")
	createStatus, created, _ := createAgent(t, addr)
	cancel()
	require.NoError(t, <-done)
	assert.Equal(t, http.StatusNotImplemented, status)
	assert.Equal(t, "not_implemented", body.Error)
	assert.Equal(t, http.StatusCreated, createStatus)
	assert.True(t, strings.HasSuffix(created.Domain, ".agents.example.test"), "domain %q is not under the file's zone", created.Domain)
	assert.Equal(t, "example.test", created.PublicationConfig.GovernanceId)
	assert.Contains(t, logs.String(), "WARNING")
	assert.Contains(t, logs.String(), "zone=agents.example.test entity=example.test")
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
zone: agents.example.test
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
	path := writeConfig(t, "listen: 127.0.0.1:1\ndata: "+data+"\nzone: agents.example.test\nstore:\n  name: sqlite\n")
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
	path := writeConfig(t, "zone: agents.example.test\nstore:\n  name: postgres\n")
	err := newApp().Run(context.Background(), []string{"dnsid-server", "serve", "--config", path})
	require.Error(t, err)
	assert.Equal(t, `unknown store.name "postgres" (known: sqlite)`, err.Error())
}

// TestUnknownAuthNameFromFile checks that an unknown auth.name in the
// file fails the command with the known names listed.
func TestUnknownAuthNameFromFile(t *testing.T) {
	path := writeConfig(t, "data: "+t.TempDir()+"\nzone: agents.example.test\nauth:\n  name: oidc\n")
	err := newApp().Run(context.Background(), []string{"dnsid-server", "serve", "--config", path})
	require.Error(t, err)
	assert.Equal(t, `unknown auth.name "oidc" (known: anonymous)`, err.Error())
}

func TestUnknownTopLevelFieldFromFile(t *testing.T) {
	path := writeConfig(t, "listen: :8080\nzone: agents.example.test\nstore_name: sqlite\n")
	err := newApp().Run(context.Background(), []string{"dnsid-server", "serve", "--config", path})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "field store_name not found")
}
