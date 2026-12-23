// Copyright 2026 Known Systems AI, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/components/auth/token"
	dnsmemory "github.com/dnsid-ai/server/components/dns/memory"
	signermemory "github.com/dnsid-ai/server/components/signer/memory"
	"github.com/dnsid-ai/server/components/store/sqlite"
	"github.com/dnsid-ai/server/config"
	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/registry/journal"
	"github.com/dnsid-ai/server/server/generated"
	"github.com/dnsid-ai/server/testkeys"
)

// httpClient disables keep-alives to prevent an unused connection from stalling the server's Shutdown.
var httpClient = &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}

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
		resp, err := httpClient.Get("http://" + addr + "/health")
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

// getAPI makes a GET to a route under /v2 on addr and returns the
// status and the error body the server answered with.
func getAPI(t *testing.T, addr, path string) (int, generated.ErrorResponse) {
	t.Helper()
	return getAPIWithToken(t, addr, path, "")
}

// getAPIWithToken is getAPI sending token as Authorization: Bearer, or
// no Authorization when token is empty.
func getAPIWithToken(t *testing.T, addr, path, token string) (int, generated.ErrorResponse) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "http://"+addr+path, nil)
	require.NoError(t, err)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	var body generated.ErrorResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	return resp.StatusCode, body
}

// getText reads path on addr and returns the status and the body as text.
func getText(t *testing.T, addr, path string) (int, string) {
	t.Helper()
	resp, err := httpClient.Get("http://" + addr + path)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(body)
}

// syncBuffer is a buffer the serve goroutine writes while the test reads.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// captureLog routes what serve logs to a buffer for the test.
func captureLog(t *testing.T) *syncBuffer {
	t.Helper()
	var buf syncBuffer
	prev := slog.Default()
	logOutput = &buf
	t.Cleanup(func() {
		logOutput = os.Stderr
		slog.SetDefault(prev)
	})
	return &buf
}

// logLines decodes every line of logs, each of which must be JSON.
func logLines(t *testing.T, logs *syncBuffer) []map[string]any {
	t.Helper()
	var lines []map[string]any
	for _, raw := range strings.Split(strings.TrimSuffix(logs.String(), "\n"), "\n") {
		var line map[string]any
		require.NoErrorf(t, json.Unmarshal([]byte(raw), &line), "not a JSON line: %s", raw)
		lines = append(lines, line)
	}
	return lines
}

// logLine is the first line of logs, all JSON, whose msg starts with
// prefix.
func logLine(t *testing.T, logs *syncBuffer, prefix string) map[string]any {
	t.Helper()
	for _, line := range logLines(t, logs) {
		if msg, _ := line["msg"].(string); strings.HasPrefix(msg, prefix) {
			return line
		}
	}
	t.Fatalf("no line's msg starts with %q:\n%s", prefix, logs.String())
	return nil
}

// startLine is the JSON start line in logs.
func startLine(t *testing.T, logs *syncBuffer) map[string]any {
	t.Helper()
	return logLine(t, logs, "dnsid-server ")
}

// TestServeLogFormat: the log is JSON lines by default, the standard
// logger's included, with the start line naming the format; a file can
// select text, and any other format fails the start naming the field.
func TestServeLogFormat(t *testing.T) {
	t.Run("json by default", func(t *testing.T) {
		logs := captureLog(t)
		serveOnce(t, freeAddr(t), "", func() { log.Print("a line from the standard logger") })
		start := startLine(t, logs)
		assert.Equal(t, "INFO", start["level"])
		assert.Equal(t, "json", start["log_format"])
		assert.Contains(t, start, "time")
		assert.Equal(t, "INFO", logLine(t, logs, "a line from the standard logger")["level"])
	})
	t.Run("text", func(t *testing.T) {
		addr := freeAddr(t)
		path := writeConfig(t, "listen: "+addr+"\ndata: "+t.TempDir()+"\nzone: agents.example.test\nlog_format: text\n")
		logs := serveFile(t, path, func(*syncBuffer) { waitHealthy(t, addr) })
		for _, line := range strings.Split(strings.TrimSuffix(logs.String(), "\n"), "\n") {
			assert.True(t, strings.HasPrefix(line, "time="), line)
		}
		assert.Regexp(t, `level=INFO msg="dnsid-server .+ listening on `+addr+`" log_format=text zone=agents.example.test `, logs.String())
	})
	t.Run("xml", func(t *testing.T) {
		file := localProfile()
		file.LogFormat = "xml"
		err := serve(context.Background(), file, true)
		require.Error(t, err)
		assert.Equal(t, `log_format "xml" is not json or text`, err.Error())
	})
}

func writeConfig(t *testing.T, doc string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "dnsid.yaml")
	require.NoError(t, os.WriteFile(path, []byte(doc), 0o600))
	return path
}

func TestServeRejectsUnknownStore(t *testing.T) {
	file := localProfile()
	file.Store = config.Plugin{Name: "mysql"}
	err := serve(context.Background(), file, true)
	require.Error(t, err)
	assert.Equal(t, `unknown store.name "mysql" (known: postgres, sqlite)`, err.Error())
}

// TestServeRequiresPostgresConnection checks that the postgres plugin is in
// the table and refuses a block without a connection.
func TestServeRequiresPostgresConnection(t *testing.T) {
	file := localProfile()
	file.Store = config.Plugin{Name: "postgres"}
	err := serve(context.Background(), file, true)
	require.Error(t, err)
	assert.Equal(t, "store: postgres: connection is required", err.Error())
}

// TestServePostgresConnectionFromUnsetVariable checks that the postgres
// connection may come from the environment, so an unset variable fails the start.
func TestServePostgresConnectionFromUnsetVariable(t *testing.T) {
	file := localProfile()
	file.Store = config.Plugin{Name: "postgres", Config: map[string]any{"connection": map[string]any{"env": "DNSID_TEST_UNSET"}}}
	err := serve(context.Background(), file, true)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "environment variable DNSID_TEST_UNSET is not set")
}

func TestServeRejectsUnknownStoreField(t *testing.T) {
	file := localProfile()
	file.Store.Config = map[string]any{"paht": ":memory:"}
	err := serve(context.Background(), file, true)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "field paht not found")
}

func TestServeRejectsUnknownAuthenticator(t *testing.T) {
	file := localProfile()
	file.Auth = config.Plugin{Name: "oidc"}
	err := serve(context.Background(), file, true)
	require.Error(t, err)
	assert.Equal(t, `unknown auth.name "oidc" (known: anonymous, token)`, err.Error())
}

func TestServeRejectsUnknownAuthField(t *testing.T) {
	file := localProfile()
	file.Auth.Config = map[string]any{"bootstrap_key": "x"}
	err := serve(context.Background(), file, true)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "field bootstrap_key not found")
}

func TestServeRejectsAuthConfigWithoutName(t *testing.T) {
	file := localProfile()
	file.Auth = config.Plugin{Config: map[string]any{"bootstrap_key": "x"}}
	err := serve(context.Background(), file, true)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "auth.name")
}

func TestServeRejectsUnknownSigner(t *testing.T) {
	file := localProfile()
	file.Signer = config.Plugin{Name: "kms"}
	err := serve(context.Background(), file, true)
	require.Error(t, err)
	assert.Equal(t, `unknown signer.name "kms" (known: file)`, err.Error())
}

func TestServeRejectsUnknownSignerField(t *testing.T) {
	file := localProfile()
	file.Signer = config.Plugin{Name: "file", Config: map[string]any{"paht": "x"}}
	err := serve(context.Background(), file, true)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "field paht not found")
}

func TestServeRejectsExternalURL(t *testing.T) {
	file := localProfile()
	file.ExternalURL = "registry.example.test"
	err := serve(context.Background(), file, true)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "external URL")
}

func TestServeStopsOnContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	file := localProfile()
	file.Listen = "127.0.0.1:0"
	done := make(chan error, 1)
	go func() { done <- serve(ctx, file, true) }()
	cancel()
	assert.NoError(t, <-done, "serve after cancel")
}

// createAgent registers a managed agent with a fresh key through the
// running server, under zone at a random label, and returns the status
// and the decoded answer.
func createAgent(t *testing.T, addr, zone string) (int, generated.RegisteredAgent) {
	t.Helper()
	key, err := json.Marshal(dnsid.GenerateEd25519KeyProvider().JWK())
	require.NoError(t, err)
	sum := sha256.Sum256(key)
	fqdn := hex.EncodeToString(sum[:8]) + "." + zone
	resp, err := httpClient.Post("http://"+addr+"/v2/agent", "application/json",
		strings.NewReader(`{"fqdn":"`+fqdn+`","public_key":`+string(key)+`}`))
	require.NoError(t, err)
	defer resp.Body.Close()
	var created generated.RegisteredAgent
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&created))
	return resp.StatusCode, created
}

// getAgent fetches the agent at fqdn through the running server and
// returns the status code and the decoded answer.
func getAgent(t *testing.T, addr, fqdn string) (int, generated.Agent) {
	t.Helper()
	resp, err := httpClient.Get("http://" + addr + "/v2/agent/" + url.PathEscape(fqdn) + "/status")
	require.NoError(t, err)
	defer resp.Body.Close()
	var detail generated.Agent
	// An assert, not a require: the caller stops the server before it
	// checks anything, like the other helpers here. Without this check an
	// error body decodes into an empty detail and nothing says so.
	if !assert.Equal(t, http.StatusOK, resp.StatusCode, "GET agent %s", fqdn) {
		return resp.StatusCode, detail
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&detail))
	return resp.StatusCode, detail
}

// TestServeWithoutFile runs the command with no file: the local profile
// answers health, its anonymous authenticator lets a request reach the
// agent list, with the warning logged at start, and an agent can be
// registered under the local zone without choosing one and read back in
// PROVISIONING.
func TestServeWithoutFile(t *testing.T) {
	logs := captureLog(t)
	addr := freeAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- newApp().Run(ctx, []string{"dnsid-server", "serve", "--listen", addr})
	}()
	waitHealthy(t, addr)
	status, body := getAPI(t, addr, "/v2/agent")
	createStatus, created := createAgent(t, addr, "test")
	detailStatus, detail := getAgent(t, addr, created.Fqdn)
	metricsStatus, metrics := getText(t, addr, "/metrics")
	cancel()
	require.NoError(t, <-done)
	assert.Equal(t, http.StatusOK, status)
	assert.Empty(t, body.Error)
	assert.Equal(t, http.StatusOK, metricsStatus)
	assert.Contains(t, metrics, "\ngo_goroutines ")
	assert.Contains(t, metrics, "\nprocess_resident_memory_bytes ")
	assert.Contains(t, metrics, `http_requests_total{method="GET",route="/v2/agent",status_code="200"} 1`)
	assert.Contains(t, metrics, "\ndnsid_pending_log_entries 0\n")
	assert.NotContains(t, metrics, created.Fqdn)
	assert.Equal(t, http.StatusCreated, createStatus)
	assert.True(t, strings.HasSuffix(created.Fqdn, "."+localZone), "domain %q is not under the local zone", created.Fqdn)
	assert.Equal(t, generated.AgentStatePROVISIONING, created.State)
	assert.Equal(t, http.StatusOK, detailStatus)
	assert.Equal(t, created.StreamId, detail.StreamId)
	assert.Equal(t, generated.AgentStatePROVISIONING, detail.State)
	assert.Equal(t, "WARN", logLine(t, logs, "auth is anonymous")["level"])
	assert.Equal(t, "WARN", logLine(t, logs, "signer is memory")["level"])
	assert.Subset(t, startLine(t, logs), map[string]any{
		"log_format": "json", "zone": "test", "entity": "registry.test", "external_url": "https://test",
		"signer": "memory", "dns": "memory", "tlog": "tessera", "tlog_origin": "test/tlog", "tlog_scope": "public",
		"resume_interval": float64(time.Minute), "events": "log",
	})
	assert.Subset(t, logLine(t, logs, "event CREATED"), map[string]any{"agent": created.Fqdn, "from": "PENDING", "to": "PROVISIONING"}, "the log plugin writes the registration's event")
	dir := logDirFromLogs(t, logs)
	assert.NoDirExists(t, dir, "the local profile's log is removed at exit")
}

// logDirFromLogs reads the local profile's log directory from the start
// lines.
func logDirFromLogs(t *testing.T, logs *syncBuffer) string {
	t.Helper()
	for _, line := range strings.Split(logs.String(), "\n") {
		if _, rest, ok := strings.Cut(line, "the log is in "); ok {
			dir, _, _ := strings.Cut(rest, " ")
			return dir
		}
	}
	t.Fatalf("no start line names the log directory:\n%s", logs.String())
	return ""
}

// entityKeyKID fetches the entity key document on host through the
// running server and returns the kid of its one key.
func entityKeyKID(t *testing.T, addr, host string) string {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+addr+"/.well-known/dnsid/entity.jwks", nil)
	require.NoError(t, err)
	req.Host = host
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equalf(t, http.StatusOK, resp.StatusCode, "body: %s", body)
	set, err := dnsid.ParseJWKS(body)
	require.NoError(t, err)
	key, err := set.CurrentRecordSigningKey(dnsid.DefaultPublishProfile)
	require.NoError(t, err)
	return key.Kid()
}

// serveOnce runs the command with the file at path until fn has used
// the server, then stops it.
func serveOnce(t *testing.T, addr, path string, fn func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- newApp().Run(ctx, []string{"dnsid-server", "serve", "--config", path, "--listen", addr})
	}()
	waitHealthy(t, addr)
	fn()
	cancel()
	require.NoError(t, <-done)
}

// TestEntityKeySurvivesRestart is the done-when check of step 4.1 at the
// command: a file selecting the file signer serves the same entity key
// after a restart on the same data directory, from a key file with mode
// 0600; a file cannot select the memory signer.
func TestEntityKeySurvivesRestart(t *testing.T) {
	data := t.TempDir()
	addr := freeAddr(t)
	path := writeConfig(t, "data: "+data+"\nzone: agents.example.test\nentity: example.test\nexternal_url: https://registry.example.test\nauth:\n  name: anonymous\n")

	var first, second string
	serveOnce(t, addr, path, func() {
		first = entityKeyKID(t, addr, "example.test")
		_, created := createAgent(t, addr, "agents.example.test")
		assert.Equal(t, "https://example.test/.well-known/dnsid/entity.jwks", created.Record.Ek)
		assert.Equal(t, "https://registry.example.test/.well-known/dnsid/status/"+created.Fqdn, created.Record.Su)
	})
	info, err := os.Stat(filepath.Join(data, entityKeyFile))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	serveOnce(t, addr, path, func() { second = entityKeyKID(t, addr, "example.test") })
	assert.Equal(t, first, second, "the key survives a restart")

	t.Run("the file block names the path", func(t *testing.T) {
		keyPath := filepath.Join(t.TempDir(), "keys", "entity.jwk")
		path := writeConfig(t, "data: "+t.TempDir()+"\nzone: agents.example.test\nsigner:\n  name: file\n  config:\n    path: "+keyPath+"\n")
		serveOnce(t, addr, path, func() { entityKeyKID(t, addr, "agents.example.test") })
		assert.FileExists(t, keyPath)
	})

	t.Run("a file cannot select the memory signer", func(t *testing.T) {
		file, err := config.Load(writeConfig(t, "data: "+t.TempDir()+"\nzone: agents.example.test\nsigner:\n  name: memory\n"))
		require.NoError(t, err)
		err = serve(context.Background(), file, false)
		require.Error(t, err)
		assert.Equal(t, `unknown signer.name "memory" (known: file)`, err.Error())
	})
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
	err := serve(context.Background(), file, true)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "zone")
}

// TestServeWithFileRefusesAPIWithoutAuth is the done-when check of step
// 2.1: a file with no auth block serves health but answers 401 on every
// /v2 request, in the contract's error shape. It logs the file
// signer's warning and not the anonymous one.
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
	status, body := getAPI(t, addr, "/v2/agent")
	cancel()
	require.NoError(t, <-done)
	assert.Equal(t, http.StatusUnauthorized, status)
	assert.Equal(t, "unauthorized", body.Error)
	assert.NotEmpty(t, body.Message)
	assert.NotContains(t, logs.String(), "auth is anonymous")
	assert.Contains(t, logs.String(), "signer is file: the entity key is stored unencrypted in ")
}

// TestServeWithAnonymousFile is the other half: a file selecting the
// anonymous authenticator lets the request reach the agent list and warns, and
// an agent registers under the file's zone with the file's entity. A chunked
// body over the file's max_request_bytes is 413.
func TestServeWithAnonymousFile(t *testing.T) {
	logs := captureLog(t)
	addr := freeAddr(t)
	path := writeConfig(t, "listen: "+addr+"\ndata: "+t.TempDir()+"\nzone: Agents.Example.Test\nentity: example.test\nauth:\n  name: anonymous\nlog_format: text\nmax_request_bytes: 1024\n")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- newApp().Run(ctx, []string{"dnsid-server", "serve", "--config", path})
	}()
	waitHealthy(t, addr)
	status, body := getAPI(t, addr, "/v2/agent")
	createStatus, created := createAgent(t, addr, "agents.example.test")
	// The wrapper hides the reader's length, so the body is sent chunked.
	resp, err := httpClient.Post("http://"+addr+"/v2/agent", "application/json", struct{ io.Reader }{strings.NewReader(strings.Repeat("a", 1025))})
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	cancel()
	require.NoError(t, <-done)
	assert.Equal(t, http.StatusRequestEntityTooLarge, resp.StatusCode)
	assert.Equal(t, http.StatusOK, status)
	assert.Empty(t, body.Error)
	assert.Equal(t, http.StatusCreated, createStatus)
	assert.True(t, strings.HasSuffix(created.Fqdn, ".agents.example.test"), "domain %q is not under the file's zone", created.Fqdn)
	assert.Equal(t, "example.test", created.Record.Gi)
	assert.Contains(t, logs.String(), `level=WARN msg="auth is anonymous`)
	assert.Contains(t, logs.String(), "zone=agents.example.test entity=example.test")
}

// TestServeWithTokenFile: a file selecting the token authenticator writes
// both token files under data at its first start, logs their paths and
// neither token, and lets a request reach the agent list with either
// token and not without one.
func TestServeWithTokenFile(t *testing.T) {
	addr := freeAddr(t)
	data := t.TempDir()
	path := writeConfig(t, "listen: "+addr+"\ndata: "+data+"\nzone: agents.example.test\nauth:\n  name: token\n")
	var tokens [2]string
	var none, wrong int
	var withToken [2]int
	logs := serveFile(t, path, func(*syncBuffer) {
		waitHealthy(t, addr)
		for i, name := range []string{token.AdminFile, token.UserFile} {
			raw, err := os.ReadFile(filepath.Join(data, name))
			require.NoError(t, err)
			tokens[i] = strings.TrimSpace(string(raw))
			withToken[i], _ = getAPIWithToken(t, addr, "/v2/agent", tokens[i])
		}
		none, _ = getAPI(t, addr, "/v2/agent")
		wrong, _ = getAPIWithToken(t, addr, "/v2/agent", tokens[0]+"x")
	})
	assert.Equal(t, [2]int{http.StatusOK, http.StatusOK}, withToken)
	assert.Equal(t, http.StatusUnauthorized, none)
	assert.Equal(t, http.StatusUnauthorized, wrong)
	assert.Contains(t, logs.String(), "auth: generated the token file "+filepath.Join(data, token.AdminFile))
	assert.Contains(t, logs.String(), "auth: generated the token file "+filepath.Join(data, token.UserFile))
	for _, token := range tokens {
		assert.NotContains(t, logs.String(), token)
	}
}

func TestServeRejectsTokenField(t *testing.T) {
	path := writeConfig(t, "listen: "+freeAddr(t)+"\ndata: "+t.TempDir()+"\nzone: agents.example.test\nauth:\n  name: token\n  config:\n    path: x\n")
	err := newApp().Run(context.Background(), []string{"dnsid-server", "serve", "--config", path})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "auth: ")
	assert.Contains(t, err.Error(), "field path not found")
}

// TestServeWithSQLiteFile runs the command with a file selecting the
// sqlite block on a path: health answers and the database file exists.
func TestServeWithSQLiteFile(t *testing.T) {
	data := t.TempDir()
	addr := freeAddr(t)
	dbPath := filepath.Join(data, "registry.db")
	path := writeConfig(t, `
listen: `+addr+`
data: `+data+`
zone: agents.example.test
store:
  name: sqlite
  config:
    path: `+dbPath+`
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

// TestPostgresConnectionFromFile checks that the file's connection URL
// reaches the postgres store: Open fails on the closed port, naming the
// URL's user and database.
func TestPostgresConnectionFromFile(t *testing.T) {
	path := writeConfig(t, "data: "+t.TempDir()+"\nzone: agents.example.test\nstore:\n  name: postgres\n  config:\n    connection: postgres://dnsid@127.0.0.1:1/registry\n")
	err := newApp().Run(context.Background(), []string{"dnsid-server", "serve", "--config", path})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "user=dnsid database=registry")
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
	path := writeConfig(t, "zone: agents.example.test\nstore:\n  name: mysql\n")
	err := newApp().Run(context.Background(), []string{"dnsid-server", "serve", "--config", path})
	require.Error(t, err)
	assert.Equal(t, `unknown store.name "mysql" (known: postgres, sqlite)`, err.Error())
}

// TestUnknownAuthNameFromFile checks that an unknown auth.name in the
// file fails the command with the known names listed.
func TestUnknownAuthNameFromFile(t *testing.T) {
	path := writeConfig(t, "data: "+t.TempDir()+"\nzone: agents.example.test\nauth:\n  name: oidc\n")
	err := newApp().Run(context.Background(), []string{"dnsid-server", "serve", "--config", path})
	require.Error(t, err)
	assert.Equal(t, `unknown auth.name "oidc" (known: anonymous, token)`, err.Error())
}

func TestUnknownTopLevelFieldFromFile(t *testing.T) {
	path := writeConfig(t, "listen: :8080\nzone: agents.example.test\nstore_name: sqlite\n")
	err := newApp().Run(context.Background(), []string{"dnsid-server", "serve", "--config", path})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "field store_name not found")
}

// serveFile runs the command on the file at path until the test's
// checks are done, then stops it and returns the log.
func serveFile(t *testing.T, path string, check func(logs *syncBuffer)) *syncBuffer {
	t.Helper()
	logs := captureLog(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- newApp().Run(ctx, []string{"dnsid-server", "serve", "--config", path})
	}()
	check(logs)
	cancel()
	require.NoError(t, <-done)
	return logs
}

// createAgentNamed registers a managed agent under the requested domain
// and returns the status and the decoded answer.
func createAgentNamed(t *testing.T, addr, domain string) (int, generated.RegisteredAgent) {
	t.Helper()
	key, err := json.Marshal(dnsid.GenerateEd25519KeyProvider().JWK())
	require.NoError(t, err)
	resp, err := httpClient.Post("http://"+addr+"/v2/agent", "application/json",
		strings.NewReader(`{"fqdn":"`+domain+`","public_key":`+string(key)+`}`))
	require.NoError(t, err)
	defer resp.Body.Close()
	var created generated.RegisteredAgent
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&created))
	return resp.StatusCode, created
}

// TestServeWithSecondZone is the done-when check: a file that gives the
// memory provider a second zone registers an agent under it with no other
// change, and the status answer names it.
func TestServeWithSecondZone(t *testing.T) {
	addr := freeAddr(t)
	path := writeConfig(t, `
listen: `+addr+`
data: `+t.TempDir()+`
zone: agents.example.test
auth:
  name: anonymous
dns:
  name: memory
  config:
    zones: [other.example.test]
`)
	var (
		createStatus, outsideStatus, detailStatus int
		created                                   generated.RegisteredAgent
		detail                                    generated.Agent
		outside                                   generated.ErrorResponse
	)
	logs := serveFile(t, path, func(*syncBuffer) {
		waitHealthy(t, addr)
		createStatus, created = createAgentNamed(t, addr, "agent.other.example.test")
		detailStatus, detail = getAgent(t, addr, "agent.other.example.test")
		outsideStatus, outside = postAPI(t, addr, "agent.example.test")
	})
	assert.Equal(t, http.StatusCreated, createStatus)
	assert.Equal(t, "agent.other.example.test", created.Fqdn)
	assert.Equal(t, http.StatusOK, detailStatus)
	assert.Equal(t, "agent.other.example.test", detail.Fqdn)
	assert.Equal(t, http.StatusBadRequest, outsideStatus)
	assert.Equal(t, "domain_outside_zone", outside.Error)
	assert.Contains(t, outside.Message, "agent.example.test")
	assert.Equal(t, "memory", startLine(t, logs)["dns"])
	assert.Equal(t, "WARN", logLine(t, logs, "dns is memory")["level"])
}

// postAPI registers an agent under domain with a fresh key and returns the
// status and the error body.
func postAPI(t *testing.T, addr, domain string) (int, generated.ErrorResponse) {
	t.Helper()
	key, err := json.Marshal(dnsid.GenerateEd25519KeyProvider().JWK())
	require.NoError(t, err)
	resp, err := httpClient.Post("http://"+addr+"/v2/agent", "application/json",
		strings.NewReader(`{"fqdn":"`+domain+`","public_key":`+string(key)+`}`))
	require.NoError(t, err)
	defer resp.Body.Close()
	var body generated.ErrorResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	return resp.StatusCode, body
}

// TestServeWithZonefile: a file selecting the zonefile plugin writes a
// zone file for the configured zone and each listed one under the data
// directory, with the block's TTL, and an agent registers under the
// second zone.
func TestServeWithZonefile(t *testing.T) {
	addr := freeAddr(t)
	data := t.TempDir()
	path := writeConfig(t, `
listen: `+addr+`
data: `+data+`
zone: agents.example.test
auth:
  name: anonymous
dns:
  name: zonefile
  config:
    zones: [other.example.test]
    ttl: 10m
`)
	var (
		createStatus int
		created      generated.RegisteredAgent
	)
	logs := serveFile(t, path, func(*syncBuffer) {
		waitHealthy(t, addr)
		createStatus, created = createAgentNamed(t, addr, "agent.other.example.test")
	})
	assert.Equal(t, http.StatusCreated, createStatus)
	assert.Equal(t, "agent.other.example.test", created.Fqdn)
	assert.Equal(t, "zonefile", startLine(t, logs)["dns"])
	assert.NotContains(t, logs.String(), "dns is memory")
	for _, zone := range []string{"agents.example.test", "other.example.test"} {
		body, err := os.ReadFile(filepath.Join(data, zonesDir, "db."+zone))
		if assert.NoError(t, err) {
			assert.Contains(t, string(body), "$ORIGIN "+zone+".")
			assert.Contains(t, string(body), "$TTL 600\n", "the block's TTL")
			assert.Contains(t, string(body), "IN\tSOA\tns."+zone+".")
		}
	}

	t.Run("a zone dropped in is seen once the cache entry expires", func(t *testing.T) {
		// A TTL under a millisecond is gone by the next lookup, so the test
		// waits on nothing.
		data := t.TempDir()
		path := writeConfig(t, "listen: "+addr+"\ndata: "+data+"\nzone: agents.example.test\nzone_cache_ttl: 1ns\nauth:\n  name: anonymous\ndns:\n  name: zonefile\n")
		var before, after int
		serveFile(t, path, func(*syncBuffer) {
			waitHealthy(t, addr)
			before, _ = postAPI(t, addr, "agent.third.example.test")
			require.NoError(t, os.WriteFile(filepath.Join(data, zonesDir, "db.third.example.test"),
				[]byte("$ORIGIN third.example.test.\n@ 3600 IN SOA ns hostmaster 1 7200 3600 1209600 60\n@ 3600 IN NS ns\n"), 0o644))
			after, _ = createAgentNamed(t, addr, "agent.third.example.test")
		})
		assert.Equal(t, http.StatusBadRequest, before)
		assert.Equal(t, http.StatusCreated, after)
	})

	t.Run("the block names the directory", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "zones")
		path := writeConfig(t, "listen: "+addr+"\ndata: "+t.TempDir()+"\nzone: agents.example.test\ndns:\n  name: zonefile\n  config:\n    dir: "+dir+"\n    nameserver: ns1.example.test\n")
		serveFile(t, path, func(*syncBuffer) { waitHealthy(t, addr) })
		body, err := os.ReadFile(filepath.Join(dir, "db.agents.example.test"))
		require.NoError(t, err)
		assert.Contains(t, string(body), "IN\tNS\tns1.example.test.")
	})
}

// issueAgent registers an agent at domain under the ed25519-a key, then
// countersigns and submits the ISSUANCE its registration carried and
// waits until the entry is accepted, by which time the resume has
// published its records.
func issueAgent(t *testing.T, addr, domain string) {
	t.Helper()
	post := func(path string, body []byte) (int, []byte) {
		resp, err := httpClient.Post("http://"+addr+path, "application/json", bytes.NewReader(body))
		require.NoError(t, err)
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp.StatusCode, raw
	}
	status, raw := post("/v2/agent", []byte(`{"fqdn":"`+domain+`","public_key":`+string(testkeys.JWK(t, "ed25519-a"))+`}`))
	require.Equalf(t, http.StatusCreated, status, "register: %s", raw)
	var created generated.RegisteredAgent
	require.NoError(t, json.Unmarshal(raw, &created))
	status, raw = post("/v2/agent/"+domain+"/events", countersigned(t, created.IssuanceEntry))
	require.Equalf(t, http.StatusAccepted, status, "submit: %s", raw)
	require.Eventually(t, func() bool {
		_, detail := getAgent(t, addr, domain)
		return detail.ChainHead != nil && detail.ChainHead.Type == generated.LogEventTypeISSUANCE && len(detail.PendingEntries) == 0 && detail.Dns == generated.DNSStatePublished
	}, 5*time.Second, 10*time.Millisecond, "the ISSUANCE is finished")
}

// TestServeAddressRecord: each agent's name resolves to the external
// URL's host: a CNAME to it when it is a name, an A when it is an IPv4
// literal, and a CNAME to the zone apex when no external URL is set. The
// records are in the zone file once the agent's ISSUANCE is submitted.
func TestServeAddressRecord(t *testing.T) {
	addr := freeAddr(t)
	const fqdn = "agent.agents.example.test"
	for name, tc := range map[string]struct {
		externalURL string
		record      string
	}{
		"a name":   {"external_url: https://Registry.Example.Test:8443\n", fqdn + ".\t300\tIN\tCNAME\tregistry.example.test.\t; agent " + fqdn + "\n"},
		"an IP":    {"external_url: https://192.0.2.10\n", fqdn + ".\t300\tIN\tA\t192.0.2.10\t; agent " + fqdn + "\n"},
		"the zone": {"", fqdn + ".\t300\tIN\tCNAME\tagents.example.test.\t; agent " + fqdn + "\n"},
	} {
		t.Run(name, func(t *testing.T) {
			data := t.TempDir()
			path := writeConfig(t, "listen: "+addr+"\ndata: "+data+"\nzone: agents.example.test\n"+tc.externalURL+"auth:\n  name: anonymous\ndns:\n  name: zonefile\n")
			var before generated.Agent
			serveFile(t, path, func(*syncBuffer) {
				waitHealthy(t, addr)
				createStatus, _ := createAgentNamed(t, addr, "other.agents.example.test")
				require.Equal(t, http.StatusCreated, createStatus)
				_, before = getAgent(t, addr, "other.agents.example.test")
				issueAgent(t, addr, fqdn)
			})
			assert.Equal(t, generated.DNSStateNone, before.Dns, "nothing is published at registration")
			body, err := os.ReadFile(filepath.Join(data, zonesDir, "db.agents.example.test"))
			require.NoError(t, err)
			assert.Contains(t, string(body), tc.record)
			assert.Contains(t, string(body), "_dnsid."+fqdn+".\t300\tIN\tTXT\t")
			assert.NotContains(t, string(body), "other.agents.example.test", "an agent with nothing submitted has no records")
		})
	}
}

// namecomStub answers Name.com's domain lookup: 200 for the one domain it
// has when the token is right, 404 for any other, and 401 for a wrong token.
func namecomStub(t *testing.T, domain string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if user, pass, _ := r.BasicAuth(); user != "operator" || pass != "the-token" {
			http.Error(w, `{"message":"Unauthorized"}`, http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodGet || r.URL.Path != "/core/v1/domains/"+domain {
			http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
			return
		}
		_, _ = io.WriteString(w, `{"domainName":"`+domain+`"}`)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// TestServeWithNamecom: a file selecting the namecom plugin, with the
// token from a file, starts once Name.com says the account has the domain.
func TestServeWithNamecom(t *testing.T) {
	addr := freeAddr(t)
	tokenFile := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(tokenFile, []byte("the-token\n"), 0o600))
	path := writeConfig(t, `
listen: `+addr+`
data: `+t.TempDir()+`
zone: agents.example.test
dns:
  name: namecom
  config:
    url: `+namecomStub(t, "example.test")+`
    username: operator
    token: {file: `+tokenFile+`}
    domain: example.test
`)
	logs := serveFile(t, path, func(*syncBuffer) { waitHealthy(t, addr) })
	assert.Equal(t, "namecom", startLine(t, logs)["dns"])
	assert.NotContains(t, logs.String(), "the-token")
}

// TestServeNamecomRefusals: a wrong token or a domain the account does not
// have fails the start, naming the zone; so does a TTL under Name.com's
// minimum.
func TestServeNamecomRefusals(t *testing.T) {
	url := namecomStub(t, "example.test")
	for name, tc := range map[string]struct {
		config map[string]any
		want   string
	}{
		"a wrong token":               {map[string]any{"url": url, "username": "operator", "token": "wrong", "domain": "example.test"}, "401"},
		"a domain not in the account": {map[string]any{"url": url, "username": "operator", "token": "the-token"}, "not held"},
		"a TTL under the minimum":     {map[string]any{"url": url, "username": "operator", "token": "the-token", "domain": "example.test", "ttl": "1m"}, "minimum"},
	} {
		t.Run(name, func(t *testing.T) {
			file := localProfile()
			file.Zone = "agents.example.test"
			file.DNS = config.Plugin{Name: "namecom", Config: tc.config}
			err := serve(context.Background(), file, true)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
			assert.NotContains(t, err.Error(), "the-token")
			if tc.want != "minimum" {
				assert.Contains(t, err.Error(), "agents.example.test")
			}
		})
	}
}

func TestServeRejectsUnknownDNSProvider(t *testing.T) {
	file := localProfile()
	file.DNS = config.Plugin{Name: "route53"}
	err := serve(context.Background(), file, true)
	require.Error(t, err)
	assert.Equal(t, `unknown dns.name "route53" (known: memory, namecom, zonefile)`, err.Error())
}

func TestServeRejectsUnknownDNSField(t *testing.T) {
	file := localProfile()
	file.DNS.Config = map[string]any{"zoens": []string{"other.example.test"}}
	err := serve(context.Background(), file, true)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "field zoens not found")
}

// TestServeRejectsNegativeDNSTTL: a negative ttl in either local plugin's
// block fails the start, naming the TTL.
func TestServeRejectsNegativeDNSTTL(t *testing.T) {
	for _, name := range []string{"memory", "zonefile"} {
		file := localProfile()
		file.DNS = config.Plugin{Name: name, Config: map[string]any{"ttl": "-1m", "dir": t.TempDir()}}
		if name == "memory" {
			delete(file.DNS.Config, "dir")
		}
		// An ended context stops a start the check misses, rather than serving.
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		err := serve(ctx, file, true)
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), "-1m0s is negative", name)
	}
}

// emptyProvider holds no zone at all.
type emptyProvider struct{ registry.DNSProvider }

func (emptyProvider) HasZone(context.Context, string) (bool, error) { return false, nil }

// TestServeRejectsZoneTheProviderDoesNotHold: a provider that does not
// hold the configured zone fails the start with the zone and the provider
// named.
func TestServeRejectsZoneTheProviderDoesNotHold(t *testing.T) {
	dnsProviders["empty"] = func(config.Plugin, string, string) (registry.DNSProvider, error) {
		return emptyProvider{}, nil
	}
	t.Cleanup(func() { delete(dnsProviders, "empty") })
	file := localProfile()
	file.Zone = "Agents.Example.Test"
	file.DNS = config.Plugin{Name: "empty"}
	err := serve(context.Background(), file, true)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "agents.example.test")
	assert.Contains(t, err.Error(), `"empty"`)
}

// duplicateMetrics is a provider whose metrics repeat the name of one
// the server registers itself.
type duplicateMetrics struct {
	registry.DNSProvider
	name string
}

func (d duplicateMetrics) ProvideMetrics() []prometheus.Collector {
	return []prometheus.Collector{prometheus.NewGauge(prometheus.GaugeOpts{Name: d.name, Help: "a copy"})}
}

// TestProvideMetricsRefused: a part whose collector the metrics registry
// refuses, a standard collector's name or a request metric's, fails the
// start with the metric named.
func TestProvideMetricsRefused(t *testing.T) {
	for _, name := range []string{"go_goroutines", "http_requests_total"} {
		t.Run(name, func(t *testing.T) {
			dnsProviders["duplicate"] = func(_ config.Plugin, zone, _ string) (registry.DNSProvider, error) {
				return duplicateMetrics{dnsmemory.New(0, zone), name}, nil
			}
			t.Cleanup(func() { delete(dnsProviders, "duplicate") })
			captureLog(t)
			file := localProfile()
			file.DNS = config.Plugin{Name: "duplicate"}
			err := serve(context.Background(), file, true)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "metrics: ")
			assert.Contains(t, err.Error(), name)
		})
	}
}

// TestServeApex: a file whose provider holds a second zone registers that
// zone's own name as an agent at its apex when the external URL's host
// is an IP literal, with the records in the zone file beside the SOA and
// NS once its ISSUANCE is submitted; the local profile refuses its zone, test, since the API is served
// on that host.
func TestServeApex(t *testing.T) {
	addr := freeAddr(t)
	data := t.TempDir()
	path := writeConfig(t, `
listen: `+addr+`
data: `+data+`
zone: agents.example.test
external_url: https://192.0.2.10
auth:
  name: anonymous
dns:
  name: zonefile
  config:
    zones: [apex.example.test]
`)
	var (
		detailStatus int
		detail       generated.Agent
	)
	serveFile(t, path, func(*syncBuffer) {
		waitHealthy(t, addr)
		issueAgent(t, addr, "apex.example.test")
		detailStatus, detail = getAgent(t, addr, "apex.example.test")
	})
	assert.Equal(t, http.StatusOK, detailStatus)
	assert.Equal(t, "apex.example.test", detail.Fqdn)
	assert.Equal(t, generated.DNSStatePublished, detail.Dns)
	body, err := os.ReadFile(filepath.Join(data, zonesDir, "db.apex.example.test"))
	require.NoError(t, err)
	assert.Contains(t, string(body), "apex.example.test.\t300\tIN\tA\t192.0.2.10\t; agent apex.example.test\n")
	assert.Contains(t, string(body), "_dnsid.apex.example.test.\t300\tIN\tTXT\t")

	t.Run("the local profile refuses its zone", func(t *testing.T) {
		captureLog(t)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- newApp().Run(ctx, []string{"dnsid-server", "serve", "--listen", addr})
		}()
		waitHealthy(t, addr)
		status, refused := postAPI(t, addr, "test")
		cancel()
		require.NoError(t, <-done)
		assert.Equal(t, http.StatusBadRequest, status)
		assert.Equal(t, "domain_reserved", refused.Error)
		assert.Contains(t, refused.Message, "test is the host of the external URL")
	})
}

// TestLogKeysSurviveRestart is the step 5.1 check at the command: a file
// profile writes the log key, the witness key and the log under its data
// directory, and a second start on the same directory reuses the keys.
func TestLogKeysSurviveRestart(t *testing.T) {
	data := t.TempDir()
	addr := freeAddr(t)
	path := writeConfig(t, "data: "+data+"\nzone: agents.example.test\nexternal_url: https://registry.example.test\nlog_format: text\ntlog:\n  config:\n    scope: testnet\n")

	logs := captureLog(t)
	serveOnce(t, addr, path, func() {})
	assert.Contains(t, logs.String(), "tlog=tessera tlog_origin=registry.example.test/tlog tlog_scope=testnet")
	for _, name := range []string{logKeyFile, logWitnessKeyFile} {
		info, err := os.Stat(filepath.Join(data, name))
		require.NoError(t, err, name)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), name)
	}
	assert.DirExists(t, filepath.Join(data, logDir))
	assert.FileExists(t, filepath.Join(data, logDir, "checkpoint"))
	first, err := os.ReadFile(filepath.Join(data, logKeyFile))
	require.NoError(t, err)
	firstWitness, err := os.ReadFile(filepath.Join(data, logWitnessKeyFile))
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(string(first), "PRIVATE+KEY+registry.example.test/tlog+"), "a note signing key named for the origin: %s", first)
	assert.True(t, strings.HasPrefix(string(firstWitness), "PRIVATE+KEY+witness.registry.example.test/tlog+"), "a note signing key named for the witness: %s", firstWitness)

	serveOnce(t, addr, path, func() {})
	second, err := os.ReadFile(filepath.Join(data, logKeyFile))
	require.NoError(t, err)
	secondWitness, err := os.ReadFile(filepath.Join(data, logWitnessKeyFile))
	require.NoError(t, err)
	assert.Equal(t, string(first), string(second), "the log key survives a restart")
	assert.Equal(t, string(firstWitness), string(secondWitness), "the witness key survives a restart")

	t.Run("a changed external URL is refused", func(t *testing.T) {
		path := writeConfig(t, "data: "+data+"\nzone: agents.example.test\nexternal_url: https://moved.example.test\n")
		err := newApp().Run(context.Background(), []string{"dnsid-server", "serve", "--config", path, "--listen", addr})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "registry.example.test/tlog")
		assert.Contains(t, err.Error(), "moved.example.test/tlog")
	})

	t.Run("the tessera block names the locations", func(t *testing.T) {
		keys := filepath.Join(t.TempDir(), "keys")
		logPath := filepath.Join(t.TempDir(), "tlog")
		path := writeConfig(t, "data: "+t.TempDir()+"\nzone: agents.example.test\ntlog:\n  name: tessera\n  config:\n    dir: "+logPath+"\n    key: "+filepath.Join(keys, "a.key")+"\n    witness_key: "+filepath.Join(keys, "b.key")+"\n")
		serveOnce(t, addr, path, func() {})
		assert.FileExists(t, filepath.Join(keys, "a.key"))
		assert.FileExists(t, filepath.Join(keys, "b.key"))
		assert.FileExists(t, filepath.Join(logPath, "checkpoint"))
	})
}

func TestServeRejectsUnknownLog(t *testing.T) {
	file := localProfile()
	file.DataDir = t.TempDir()
	file.Signer = config.Plugin{} // the memory signer is the local profile's alone
	file.TLog = config.Plugin{Name: "s3"}
	err := serve(context.Background(), file, false)
	require.Error(t, err)
	assert.Equal(t, `unknown tlog.name "s3" (known: tessera)`, err.Error())
}

func TestServeRejectsUnknownLogField(t *testing.T) {
	file := localProfile()
	file.DataDir = t.TempDir()
	file.Signer = config.Plugin{} // the memory signer is the local profile's alone
	file.TLog = config.Plugin{Name: "tessera", Config: map[string]any{"path": "x"}}
	err := serve(context.Background(), file, false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "field path not found")
}

func TestServeRejectsUnknownLogScope(t *testing.T) {
	file := localProfile()
	file.DataDir = t.TempDir()
	file.TLog = config.Plugin{Name: "tessera", Config: map[string]any{"scope": "staging"}}
	err := serve(context.Background(), file, true)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "staging")
}

// TestServeEvents: an events block naming none starts and writes no
// event line, an unknown name lists the known ones, and a key the
// plugin does not declare is refused.
func TestServeEvents(t *testing.T) {
	t.Run("none", func(t *testing.T) {
		logs := captureLog(t)
		addr := freeAddr(t)
		path := writeConfig(t, "data: "+t.TempDir()+"\nzone: agents.example.test\nauth:\n  name: anonymous\nevents:\n  name: none\n")
		serveOnce(t, addr, path, func() {
			status, _ := createAgent(t, addr, "agents.example.test")
			require.Equal(t, http.StatusCreated, status)
		})
		assert.Subset(t, startLine(t, logs), map[string]any{"events": "none"})
		assert.NotContains(t, logs.String(), "event CREATED")
	})
	t.Run("unknown name", func(t *testing.T) {
		file := localProfile()
		file.Events = config.Plugin{Name: "kafka"}
		err := serve(context.Background(), file, true)
		require.Error(t, err)
		assert.Equal(t, `unknown events.name "kafka" (known: log, none)`, err.Error())
	})
	for _, name := range []string{eventsLog, eventsNone} {
		t.Run("unknown key under "+name, func(t *testing.T) {
			file := localProfile()
			file.Events = config.Plugin{Name: name, Config: map[string]any{"level": "debug"}}
			err := serve(context.Background(), file, true)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "events: ")
			assert.Contains(t, err.Error(), "field level not found")
		})
	}
}

// TestServeOpensJournal: a file profile keeps the pending-entry journal
// under the data directory, and the resume interval decodes and defaults.
func TestServeOpensJournal(t *testing.T) {
	t.Run("a second server on the same data directory fails", func(t *testing.T) {
		data := t.TempDir()
		held, err := journal.Open(filepath.Join(data, journal.File))
		require.NoError(t, err)
		defer held.Close()
		file := localProfile()
		file.DataDir = data
		file.Signer = config.Plugin{} // the memory signer is the local profile's alone
		err = serve(context.Background(), file, false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "is in use by another server process")
		assert.NoDirExists(t, filepath.Join(data, logDir), "the log was not touched")
	})

	logs := captureLog(t)
	data := t.TempDir()
	path := writeConfig(t, "data: "+data+"\nzone: agents.example.test\nresume_interval: 50ms\nlog_format: text\n")
	serveOnce(t, freeAddr(t), path, func() {})
	assert.FileExists(t, filepath.Join(data, journal.File))
	assert.Contains(t, logs.String(), " resume_interval=50ms ")

	path = writeConfig(t, "data: "+t.TempDir()+"\nzone: agents.example.test\nlog_format: text\n")
	serveOnce(t, freeAddr(t), path, func() {})
	assert.Contains(t, logs.String(), " resume_interval=1m0s ", "a minute by default")
}

// TestServeRefusesLogOlderThanJournal: a journal that finished an entry
// over a log that does not reach it stops the start before the listener
// opens, naming both numbers.
func TestServeRefusesLogOlderThanJournal(t *testing.T) {
	data := t.TempDir()
	j, err := journal.Open(filepath.Join(data, journal.File))
	require.NoError(t, err)
	require.NoError(t, j.Complete(context.Background(), "agent.agents.example.test", 0, 2))
	require.NoError(t, j.Close())

	addr := freeAddr(t)
	file := localProfile()
	file.DataDir, file.Listen = data, addr
	file.Signer = config.Plugin{} // the memory signer is the local profile's alone
	err = serve(context.Background(), file, false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "highest_index=2 log_size=0")
	_, dialErr := net.Dial("tcp", addr)
	assert.Error(t, dialErr, "the listener never opened")
}

// blockedLog is an empty log whose Append blocks until its context ends,
// and which records whether it closed after that Append returned.
type blockedLog struct {
	openedLog
	started             chan struct{}
	returned, afterward atomic.Bool
}

func (*blockedLog) Prefix() string                       { return "https://registry.example.test/tlog" }
func (*blockedLog) Scope() string                        { return "public" }
func (*blockedLog) Size(context.Context) (uint64, error) { return 0, nil }
func (*blockedLog) Find(context.Context, string, uint64, uint64) ([]registry.LoggedEntry, error) {
	return nil, nil
}

func (l *blockedLog) Append(ctx context.Context, _ []byte) (uint64, error) {
	l.started <- struct{}{}
	<-ctx.Done()
	l.returned.Store(true)
	return 0, ctx.Err()
}

func (l *blockedLog) Close(context.Context) error {
	l.afterward.Store(l.returned.Load())
	return nil
}

// TestShutdownWaitsForBackgroundAppend: shutdown ends an acknowledged
// entry's append in progress and waits for it before it closes the log.
func TestShutdownWaitsForBackgroundAppend(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(sqlite.Memory)
	require.NoError(t, err)
	signer, err := signermemory.New()
	require.NoError(t, err)
	l := &blockedLog{started: make(chan struct{}, 1)}
	reg, err := registry.New(st, registry.Options{Zone: "agents.example.test", Entity: "example.test", ExternalURL: "https://registry.example.test",
		Signer: signer, DNSProvider: dnsmemory.New(0, "agents.example.test"), TransparencyLog: l})
	require.NoError(t, err)
	key, err := registry.ParseOperationalKey(testkeys.JWK(t, "ed25519-a"))
	require.NoError(t, err)
	agent, err := reg.Create(ctx, registry.CreateRequest{FQDN: "alice.agents.example.test", OperationalKey: key})
	require.NoError(t, err)
	prepared, err := reg.PreparedIssuance(ctx, agent.FQDN)
	require.NoError(t, err)

	run := &running{store: st, tlog: &profileLog{openedLog: l}}
	loopCtx, stop := context.WithCancel(ctx)
	run.stopResumePending, run.resumePendingDone = stop, make(chan struct{})
	go func() {
		defer close(run.resumePendingDone)
		reg.Run(loopCtx, time.Hour)
	}()
	result, err := reg.Submit(ctx, agent.FQDN, countersigned(t, prepared))
	require.NoError(t, err)
	require.Equal(t, registry.SubmissionQueued, result.State)
	<-l.started

	require.NoError(t, run.shutdown())
	assert.True(t, l.afterward.Load(), "the log closed after the append returned")
}

// countersigned adds the ed25519-a key's countersignature to prepared.
func countersigned(t *testing.T, prepared []byte) []byte {
	t.Helper()
	path := filepath.Join(t.TempDir(), "operational.json")
	require.NoError(t, os.WriteFile(path, testkeys.JWK(t, "ed25519-a-private"), 0o600))
	keys, err := dnsid.NewLocalKeyProvider(path)
	require.NoError(t, err)
	var lr struct {
		LR string `json:"lr"`
	}
	require.NoError(t, json.Unmarshal(prepared, &lr))
	client, err := c2sptlog.New(lr.LR)
	require.NoError(t, err)
	event, err := client.ParsePreparedEvent(prepared)
	require.NoError(t, err)
	event, err = client.SignPreparedEvent(context.Background(), event, c2sptlog.SignerOperationalCountersignature, keys)
	require.NoError(t, err)
	entry, err := client.PreparedEntryBytes(context.Background(), event)
	require.NoError(t, err)
	return entry
}
