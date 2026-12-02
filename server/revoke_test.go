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
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/components/tlog/tessera"
	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/server/generated"
)

// flakyLog is a tessera log whose Size, Append and Find fail
// with the error set for each.
type flakyLog struct {
	*tessera.Log
	sizeErr, appendErr, findErr error
}

func (l *flakyLog) Size(ctx context.Context) (uint64, error) {
	if l.sizeErr != nil {
		return 0, l.sizeErr
	}
	return l.Log.Size(ctx)
}

func (l *flakyLog) Append(ctx context.Context, entry []byte) (uint64, error) {
	if l.appendErr != nil {
		return 0, l.appendErr
	}
	return l.Log.Append(ctx, entry)
}

func (l *flakyLog) Find(ctx context.Context, fqdn string, from, limit uint64) ([]registry.LoggedEntry, error) {
	if l.findErr != nil {
		return nil, l.findErr
	}
	return l.Log.Find(ctx, fqdn, from, limit)
}

// lifecycle posts body to the agent's revoke or cancel route and returns
// the status and the body, checked against the contract.
func lifecycle(t *testing.T, h http.Handler, route, body string) (int, []byte) {
	t.Helper()
	return lifecycleWith(t, context.Background(), h, route, body)
}

// lifecycleWith is lifecycle under ctx.
func lifecycleWith(t *testing.T, ctx context.Context, h http.Handler, route, body string) (int, []byte) {
	t.Helper()
	resp, raw := lifecycleResponse(t, ctx, h, route, body)
	return resp.StatusCode, raw
}

// lifecycleResponse is lifecycleWith answering the response, its body
// read.
func lifecycleResponse(t *testing.T, ctx context.Context, h http.Handler, route, body string) (*http.Response, []byte) {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/v2/agent/"+issuanceFQDN+"/"+route, reader)
	req.Host = "registry.example.test"
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp := serve(t, h, req)
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp, raw
}

// lifecycleAgent decodes a lifecycle route's 200 body as the contract's
// Agent.
func lifecycleAgent(t *testing.T, body []byte) generated.Agent {
	t.Helper()
	var got generated.Agent
	require.NoError(t, json.Unmarshal(body, &got))
	return got
}

func revokeBody(reason string) string {
	return `{"reason":"` + reason + `"}`
}

// activateAgent takes the agent through its ISSUANCE entry, with r's Run
// appending it as serve's does, and returns the entry.
func activateAgent(t *testing.T, h http.Handler, r *registry.Registry) []byte {
	t.Helper()
	prepared, lr := prepare(t, h)
	entry := countersign(t, lr, prepared)
	resp, body := postEntry(t, h, issuanceFQDN, "events", entry)
	require.Equalf(t, http.StatusAccepted, resp.StatusCode, "body: %s", body)
	runRegistry(t, r)
	waitLogged(t, h)
	return entry
}

func errorCode(t *testing.T, raw []byte) string {
	t.Helper()
	return errorBody(t, raw).Error
}

// TestRevokeRoutes is the done-when check on the server side: an ACTIVE agent is revoked with its reason mapped to
// the specification's code and its REVOCATION in the log, the same
// revoke answers the same, and a PROVISIONING agent is cancelled.
func TestRevokeRoutes(t *testing.T) {
	ctx := context.Background()
	t.Run("revoke an active agent", func(t *testing.T) {
		l := openTLog(t)
		h, r, _ := issuanceServer(t, l)
		activateAgent(t, h, r)
		status, got := lifecycle(t, h, "revoke", revokeBody("cessationOfOperation"))
		require.Equalf(t, http.StatusOK, status, "body: %s", got)
		detail := agentStatus(t, h)
		assert.Equal(t, detail, lifecycleAgent(t, got), "the revoke answers the agent as the status route does")
		assert.Equal(t, generated.AgentStateREVOKED, detail.State)
		require.NotNil(t, detail.RevocationReason)
		assert.Equal(t, generated.RevocationReasonCessationOfOperation, *detail.RevocationReason)
		assert.Equal(t, generated.DNSStateWithdrawn, detail.Dns)
		assert.Empty(t, detail.PendingEntries)
		size, err := l.Size(ctx)
		require.NoError(t, err)
		assert.Equal(t, uint64(2), size, "the ISSUANCE and the REVOCATION")

		status, again := lifecycle(t, h, "revoke", revokeBody("cessationOfOperation"))
		require.Equal(t, http.StatusOK, status)
		assert.JSONEq(t, string(got), string(again))
		size, err = l.Size(ctx)
		require.NoError(t, err)
		assert.Equal(t, uint64(2), size, "nothing appended again")
	})
	for _, reason := range []generated.RevocationReason{
		generated.RevocationReasonKeyCompromise,
		generated.RevocationReasonPolicyViolation,
		generated.RevocationReasonSuperseded,
	} {
		t.Run("revoke for "+string(reason), func(t *testing.T) {
			h, r, _ := issuanceServer(t, openTLog(t))
			activateAgent(t, h, r)
			status, got := lifecycle(t, h, "revoke", revokeBody(string(reason)))
			require.Equalf(t, http.StatusOK, status, "body: %s", got)
			detail := agentStatus(t, h)
			require.NotNil(t, detail.RevocationReason)
			assert.Equal(t, reason, *detail.RevocationReason)
		})
	}
	t.Run("cancel a registration", func(t *testing.T) {
		h, _, _ := issuanceServer(t, openTLog(t))
		status, got := lifecycle(t, h, "cancel", "")
		require.Equalf(t, http.StatusOK, status, "body: %s", got)
		detail := agentStatus(t, h)
		assert.Equal(t, detail, lifecycleAgent(t, got))
		assert.True(t, detail.Cancelled)
		assert.Equal(t, generated.AgentStateREVOKED, detail.State)
		assert.Nil(t, detail.RevocationReason, "a cancel logs no REVOCATION, so it has no reason")
		status, again := lifecycle(t, h, "cancel", "")
		require.Equal(t, http.StatusOK, status)
		assert.JSONEq(t, string(got), string(again))
	})
	t.Run("revoke before the ISSUANCE is a cancel", func(t *testing.T) {
		h, _, _ := issuanceServer(t, openTLog(t))
		status, body := lifecycle(t, h, "revoke", revokeBody("keyCompromise"))
		require.Equalf(t, http.StatusOK, status, "body: %s", body)
		got := lifecycleAgent(t, body)
		assert.True(t, got.Cancelled)
		assert.Equal(t, generated.AgentStateREVOKED, got.State)
		assert.Nil(t, got.RevocationReason)
		status, again := lifecycle(t, h, "cancel", "")
		require.Equalf(t, http.StatusOK, status, "a cancel of the cancelled agent answers it: %s", again)
		assert.JSONEq(t, string(body), string(again))
	})
}

// TestRevokeRoutesRefuse: every refusal of the two routes, with its code.
func TestRevokeRoutesRefuse(t *testing.T) {
	t.Run("another reason", func(t *testing.T) {
		h, r, _ := issuanceServer(t, openTLog(t))
		activateAgent(t, h, r)
		status, _ := lifecycle(t, h, "revoke", revokeBody("cessationOfOperation"))
		require.Equal(t, http.StatusOK, status)
		status, body := lifecycle(t, h, "revoke", revokeBody("keyCompromise"))
		assert.Equal(t, http.StatusConflict, status)
		assert.Equal(t, "wrong_state", errorCode(t, body))
	})
	t.Run("a reason outside the contract", func(t *testing.T) {
		h, _, _ := issuanceServer(t, openTLog(t))
		status, _ := lifecycle(t, h, "revoke", revokeBody("bored"))
		assert.Equal(t, http.StatusBadRequest, status)
	})
	t.Run("unknown agent", func(t *testing.T) {
		h, _, _ := issuanceServer(t, openTLog(t))
		req := httptest.NewRequest(http.MethodPost, "/v2/agent/other.agents.example.test/cancel", nil)
		req.Host = "registry.example.test"
		resp := serve(t, h, req)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	})
	t.Run("retired", func(t *testing.T) {
		h, r, store := issuanceServer(t, openTLog(t))
		activateAgent(t, h, r)
		agent, err := store.GetAgent(t.Context(), issuanceFQDN)
		require.NoError(t, err)
		agent.State = dnsidlog.AgentStateRetired
		require.NoError(t, store.UpdateAgent(t.Context(), agent))
		status, body := lifecycle(t, h, "revoke", revokeBody("cessationOfOperation"))
		assert.Equal(t, http.StatusConflict, status)
		assert.Equal(t, "wrong_state", errorCode(t, body))
	})
	t.Run("cancel an issued agent", func(t *testing.T) {
		h, r, _ := issuanceServer(t, openTLog(t))
		activateAgent(t, h, r)
		status, body := lifecycle(t, h, "cancel", "")
		assert.Equal(t, http.StatusConflict, status)
		assert.Equal(t, "wrong_state", errorCode(t, body))
		assert.Contains(t, errorBody(t, body).Message, "revoke or retire")
		assert.Equal(t, generated.AgentStateACTIVE, agentStatus(t, h).State)
	})
	t.Run("waits for the ISSUANCE append, busy when the request ends first", func(t *testing.T) {
		busy := func(t *testing.T, codes ErrorCodes) *dnsid.RegistryAPIError {
			l := &heldLog{Log: openTLog(t), started: make(chan struct{}, 2), release: make(chan struct{})}
			h, r, _ := issuanceServerWith(t, l, codes)
			prepared, lr := prepare(t, h)
			resp, _ := postEntry(t, h, issuanceFQDN, "events", countersign(t, lr, prepared))
			require.Equal(t, http.StatusAccepted, resp.StatusCode)
			runRegistry(t, r)
			<-l.started
			ended, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cancel()
			resp, body := lifecycleResponse(t, ended, h, "revoke", revokeBody("cessationOfOperation"))
			assert.Equal(t, "1", resp.Header.Get("Retry-After"))

			waited := make(chan int)
			go func() {
				status, _ := lifecycle(t, h, "revoke", revokeBody("cessationOfOperation"))
				waited <- status
			}()
			close(l.release)
			assert.Equal(t, http.StatusOK, <-waited, "a revoke waits for the append and goes on")
			assert.Equal(t, generated.AgentStateREVOKED, agentStatus(t, h).State)
			return sdkError(t, resp.StatusCode, body)
		}
		e := busy(t, ErrorCodes{})
		assert.Equal(t, http.StatusServiceUnavailable, e.StatusCode)
		assert.Equal(t, "submission_busy", e.Code)
		t.Run("legacy", func(t *testing.T) {
			assertRetrySame(t, busy(t, legacyCodes(t)), http.StatusServiceUnavailable, "TLOG_SUBMISSION_BUSY", dnsid.SubmissionStatePending)
		})
	})
	t.Run("pending ISSUANCE the log cannot append", func(t *testing.T) {
		l := &flakyLog{Log: openTLog(t), appendErr: assert.AnError}
		h, _, _ := issuanceServer(t, l)
		prepared, lr := prepare(t, h)
		resp, _ := postEntry(t, h, issuanceFQDN, "events", countersign(t, lr, prepared))
		require.Equal(t, http.StatusAccepted, resp.StatusCode, "journaled and never appended")
		l.appendErr = assert.AnError
		status, body := lifecycle(t, h, "revoke", revokeBody("cessationOfOperation"))
		require.Equalf(t, http.StatusOK, status, "a revoke never waits on the log; body: %s", body)
		got := lifecycleAgent(t, body)
		assert.Equal(t, generated.AgentStateREVOKED, got.State)
		assert.False(t, got.Cancelled, "the ISSUANCE is queued")
		assert.Nil(t, got.ChainHead)
		assert.Equal(t, []string{"ISSUANCE", "REVOCATION"}, pendingTypes(got))
		assert.Equal(t, generated.AgentStateREVOKED, agentStatus(t, h).State)
		page, _ := decodePage(t, list(t, h, nil))
		require.Len(t, page.Agents, 1)
		assert.Equal(t, got, page.Agents[0], "the list reads the queue too")
	})
	t.Run("log does not answer", func(t *testing.T) {
		l := &flakyLog{Log: openTLog(t)}
		h, r, _ := issuanceServer(t, l)
		activateAgent(t, h, r)
		l.sizeErr = assert.AnError
		status, body := lifecycle(t, h, "revoke", revokeBody("cessationOfOperation"))
		require.Equalf(t, http.StatusOK, status, "body: %s", body)
		assert.Equal(t, generated.AgentStateREVOKED, agentStatus(t, h).State)
	})
}

// TestRevokePending: when the REVOCATION append fails the revoke still
// answers 200 with the agent REVOKED and its head at the ISSUANCE, and a
// replay once the log answers moves the head to the REVOCATION.
func TestRevokePending(t *testing.T) {
	l := &flakyLog{Log: openTLog(t)}
	h, r, _ := issuanceServer(t, l)
	activateAgent(t, h, r)
	l.appendErr = assert.AnError
	status, body := lifecycle(t, h, "revoke", revokeBody("cessationOfOperation"))
	require.Equalf(t, http.StatusOK, status, "body: %s", body)
	got := lifecycleAgent(t, body)
	assert.Equal(t, generated.AgentStateREVOKED, got.State)
	require.NotNil(t, got.ChainHead)
	assert.Equal(t, generated.LogEventTypeISSUANCE, got.ChainHead.Type)
	assert.Equal(t, []string{"REVOCATION"}, pendingTypes(got))
	assert.Equal(t, generated.DNSStatePending, got.Dns, "the row stays until the entry is finished")
	assert.Equal(t, generated.AgentStateREVOKED, agentStatus(t, h).State)

	l.appendErr = nil
	status, body = lifecycle(t, h, "revoke", revokeBody("cessationOfOperation"))
	require.Equal(t, http.StatusOK, status)
	got = lifecycleAgent(t, body)
	require.NotNil(t, got.ChainHead)
	assert.Equal(t, generated.LogEventTypeREVOCATION, got.ChainHead.Type)
	assert.Empty(t, got.PendingEntries)
	assert.Equal(t, generated.DNSStateWithdrawn, got.Dns)
}

// TestLifecycleStreamID: revoke, cancel and retire naming the agent's own
// stream_id act as without one; naming an earlier registration's stream
// is 409 wrong_state naming both streams, and the current agent is as it
// was.
func TestLifecycleStreamID(t *testing.T) {
	t.Run("the agent's own stream", func(t *testing.T) {
		h, r, _ := issuanceServer(t, openTLog(t))
		activateAgent(t, h, r)
		stream := agentStatus(t, h).StreamId
		status, body := lifecycle(t, h, "revoke?stream_id="+stream, revokeBody("keyCompromise"))
		require.Equalf(t, http.StatusOK, status, "body: %s", body)
		got := lifecycleAgent(t, body)
		assert.Equal(t, stream, got.StreamId)
		assert.Equal(t, generated.AgentStateREVOKED, got.State)
	})
	t.Run("an earlier registration's stream", func(t *testing.T) {
		h, r, _ := issuanceServer(t, openTLog(t))
		status, body := lifecycle(t, h, "cancel", "")
		require.Equalf(t, http.StatusOK, status, "body: %s", body)
		old := lifecycleAgent(t, body).StreamId
		resp := create(t, h, `{"fqdn":"`+issuanceFQDN+`","public_key":`+string(publicJWK(t))+`}`)
		resp.Body.Close()
		require.Equal(t, http.StatusCreated, resp.StatusCode)
		current := agentStatus(t, h)
		require.NotEqual(t, old, current.StreamId)

		for _, call := range []struct{ route, body string }{
			{"revoke", revokeBody("keyCompromise")},
			{"cancel", ""},
			{"retire", ""},
		} {
			status, body := lifecycle(t, h, call.route+"?stream_id="+old, call.body)
			require.Equalf(t, http.StatusConflict, status, "%s: %s", call.route, body)
			refused := errorBody(t, body)
			assert.Equal(t, "wrong_state", refused.Error, call.route)
			assert.Contains(t, refused.Message, old, call.route)
			assert.Contains(t, refused.Message, current.StreamId, call.route)
		}
		assert.Equal(t, current, agentStatus(t, h), "the current agent is as it was")

		activateAgent(t, h, r)
		status, body = lifecycle(t, h, "retire?stream_id="+old, "")
		require.Equalf(t, http.StatusConflict, status, "body: %s", body)
		assert.Equal(t, generated.AgentStateACTIVE, agentStatus(t, h).State)
	})
	t.Run("no agent", func(t *testing.T) {
		h, _, _ := issuanceServer(t, openTLog(t))
		req := httptest.NewRequest(http.MethodPost, "/v2/agent/other.agents.example.test/cancel?stream_id=c3RyZWFt", nil)
		req.Host = "registry.example.test"
		resp := serve(t, h, req)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	})
}

// TestBusyWhileHeld: a registration of the name and a cancel each wait
// while the resume pending process holds the agent, and answer 503 busy
// with Retry-After when the request ends first.
func TestBusyWhileHeld(t *testing.T) {
	l := &heldLog{Log: openTLog(t), started: make(chan struct{}, 2), release: make(chan struct{})}
	h, r, _ := issuanceServer(t, l)
	prepared, lr := prepare(t, h)
	resp, _ := postEntry(t, h, issuanceFQDN, "events", countersign(t, lr, prepared))
	require.Equal(t, http.StatusAccepted, resp.StatusCode)
	runRegistry(t, r)
	<-l.started
	defer close(l.release)
	ended := func(t *testing.T) context.Context {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		t.Cleanup(cancel)
		return ctx
	}

	t.Run("registration", func(t *testing.T) {
		body := `{"fqdn":"` + issuanceFQDN + `","public_key":` + string(publicJWK(t)) + `}`
		req := httptest.NewRequestWithContext(ended(t), http.MethodPost, "/v2/agent", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp := serve(t, h, req)
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
		assert.Equal(t, "1", resp.Header.Get("Retry-After"))
		assert.Equal(t, "submission_busy", errorCode(t, raw))
	})
	t.Run("cancel", func(t *testing.T) {
		resp, body := lifecycleResponse(t, ended(t), h, "cancel", "")
		assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
		assert.Equal(t, "1", resp.Header.Get("Retry-After"))
		assert.Equal(t, "submission_busy", errorCode(t, body))
	})
}
