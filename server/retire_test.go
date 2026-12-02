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

package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/server/generated"
)

// TestRetireRoute is the done-when check on the server side: an ACTIVE agent is retired with its records
// withdrawn, its RETIREMENT in the log, its key still served and its
// status document RETIRED, and retiring again answers the same.
func TestRetireRoute(t *testing.T) {
	ctx := context.Background()
	l := openTLog(t)
	h, r, _ := issuanceServer(t, l)
	activateAgent(t, h, r)

	status, got := lifecycle(t, h, "retire", "")
	require.Equalf(t, http.StatusOK, status, "body: %s", got)
	detail := agentStatus(t, h)
	assert.Equal(t, detail, lifecycleAgent(t, got), "the retire answers the agent as the status route does")
	assert.Equal(t, generated.AgentStateRETIRED, detail.State)
	assert.Nil(t, detail.RevocationReason)
	assert.Equal(t, generated.DNSStateWithdrawn, detail.Dns)
	size, err := l.Size(ctx)
	require.NoError(t, err)
	assert.Equal(t, uint64(2), size, "the ISSUANCE and the RETIREMENT")

	status, again := lifecycle(t, h, "retire", "")
	require.Equal(t, http.StatusOK, status)
	assert.JSONEq(t, string(got), string(again))
	size, err = l.Size(ctx)
	require.NoError(t, err)
	assert.Equal(t, uint64(2), size, "nothing appended again")

	t.Run("the key is still served", func(t *testing.T) {
		fetchJWKS(t, h, issuanceFQDN)
	})
	t.Run("the status document says RETIRED", func(t *testing.T) {
		resp, doc, members := fetchStatus(t, h, "registry.example.test", issuanceFQDN)
		assert.Equal(t, statusSettledCacheControl, resp.Header.Get("Cache-Control"))
		assert.Equal(t, dnsid.AgentStateRetired, doc.State)
		assert.NotContains(t, members, "revocationReason")
	})
	t.Run("revoke and cancel are refused", func(t *testing.T) {
		status, body := lifecycle(t, h, "revoke", revokeBody("keyCompromise"))
		assert.Equal(t, http.StatusConflict, status)
		assert.Equal(t, "wrong_state", errorCode(t, body))
		status, body = lifecycle(t, h, "cancel", "")
		assert.Equal(t, http.StatusConflict, status)
		assert.Equal(t, "wrong_state", errorCode(t, body))
	})
}

// TestRetireRouteRefuses: every refusal of the route, with its code.
func TestRetireRouteRefuses(t *testing.T) {
	t.Run("provisioning", func(t *testing.T) {
		h, _, _ := issuanceServer(t, openTLog(t))
		status, body := lifecycle(t, h, "retire", "")
		assert.Equal(t, http.StatusConflict, status)
		assert.Equal(t, "wrong_state", errorCode(t, body))
		assert.Contains(t, errorBody(t, body).Message, "retire needs an ACTIVE agent")
	})
	t.Run("revoked", func(t *testing.T) {
		h, r, _ := issuanceServer(t, openTLog(t))
		activateAgent(t, h, r)
		status, _ := lifecycle(t, h, "revoke", revokeBody("cessationOfOperation"))
		require.Equal(t, http.StatusOK, status)
		status, body := lifecycle(t, h, "retire", "")
		assert.Equal(t, http.StatusConflict, status)
		assert.Equal(t, "wrong_state", errorCode(t, body))
	})
	t.Run("unknown agent", func(t *testing.T) {
		h, _, _ := issuanceServer(t, openTLog(t))
		req := httptest.NewRequest(http.MethodPost, "/v2/agent/other.agents.example.test/retire", nil)
		req.Host = "registry.example.test"
		resp := serve(t, h, req)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	})
	t.Run("waits for the ISSUANCE append, busy when the request ends first", func(t *testing.T) {
		l := &heldLog{Log: openTLog(t), started: make(chan struct{}, 2), release: make(chan struct{})}
		h, r, _ := issuanceServer(t, l)
		prepared, lr := prepare(t, h)
		resp, _ := postEntry(t, h, issuanceFQDN, "events", countersign(t, lr, prepared))
		require.Equal(t, http.StatusAccepted, resp.StatusCode)
		runRegistry(t, r)
		<-l.started
		ended, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		resp, body := lifecycleResponse(t, ended, h, "retire", "")
		assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
		assert.Equal(t, "1", resp.Header.Get("Retry-After"))
		assert.Equal(t, "submission_busy", errorCode(t, body))

		waited := make(chan int)
		go func() {
			status, _ := lifecycle(t, h, "retire", "")
			waited <- status
		}()
		close(l.release)
		assert.Equal(t, http.StatusOK, <-waited, "a retire waits for the append and goes on")
		assert.Equal(t, generated.AgentStateRETIRED, agentStatus(t, h).State)
	})
	t.Run("pending ISSUANCE", func(t *testing.T) {
		l := &flakyLog{Log: openTLog(t), appendErr: assert.AnError}
		h, _, _ := issuanceServer(t, l)
		prepared, lr := prepare(t, h)
		resp, _ := postEntry(t, h, issuanceFQDN, "events", countersign(t, lr, prepared))
		require.Equal(t, http.StatusAccepted, resp.StatusCode, "journaled and never appended")
		l.findErr = assert.AnError
		status, body := lifecycle(t, h, "retire", "")
		assert.Equal(t, http.StatusConflict, status)
		assert.Equal(t, "wrong_state", errorCode(t, body))
		assert.Equal(t, generated.AgentStatePROVISIONING, agentStatus(t, h).State, "nothing changed")
	})
}

// TestRetirePending: when the RETIREMENT append fails the retire still
// answers 200 with the agent RETIRED and its head at the ISSUANCE, and a
// replay once the log answers moves the head to the RETIREMENT.
func TestRetirePending(t *testing.T) {
	l := &flakyLog{Log: openTLog(t)}
	h, r, _ := issuanceServer(t, l)
	activateAgent(t, h, r)
	l.appendErr = assert.AnError
	status, body := lifecycle(t, h, "retire", "")
	require.Equalf(t, http.StatusOK, status, "body: %s", body)
	got := lifecycleAgent(t, body)
	assert.Equal(t, generated.AgentStateRETIRED, got.State)
	assert.Equal(t, []string{"RETIREMENT"}, pendingTypes(got))
	assert.Equal(t, generated.DNSStatePending, got.Dns, "the row stays until the entry is finished")
	assert.Equal(t, generated.AgentStateRETIRED, agentStatus(t, h).State)

	l.appendErr = nil
	status, body = lifecycle(t, h, "retire", "")
	require.Equal(t, http.StatusOK, status)
	got = lifecycleAgent(t, body)
	require.NotNil(t, got.ChainHead)
	assert.Equal(t, generated.LogEventTypeRETIREMENT, got.ChainHead.Type)
	assert.Empty(t, got.PendingEntries)
	assert.Equal(t, generated.DNSStateWithdrawn, got.Dns)
}
