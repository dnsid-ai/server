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
	return resp.StatusCode, raw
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
	resp, body := postEntry(t, h, issuanceFQDN, "tlog/events", entry)
	require.Equalf(t, http.StatusAccepted, resp.StatusCode, "body: %s", body)
	runRegistry(t, r)
	waitAccepted(t, h)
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
		assert.JSONEq(t, `{"id":"`+issuanceFQDN+`","status":"REVOKED"}`, string(got))
		detail := agentStatus(t, h)
		assert.Equal(t, generated.RegistryStatusREVOKED, detail.Status)
		require.NotNil(t, detail.ProtocolStatus.RevocationReason)
		assert.Equal(t, generated.ProtocolRevocationReasonCessationOfOperation, *detail.ProtocolStatus.RevocationReason)
		assert.False(t, detail.DnsPublished)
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
	for _, reason := range []generated.ProtocolRevocationReason{
		generated.ProtocolRevocationReasonKeyCompromise,
		generated.ProtocolRevocationReasonPolicyViolation,
		generated.ProtocolRevocationReasonSuperseded,
	} {
		t.Run("revoke for "+string(reason), func(t *testing.T) {
			h, r, _ := issuanceServer(t, openTLog(t))
			activateAgent(t, h, r)
			status, got := lifecycle(t, h, "revoke", revokeBody(string(reason)))
			require.Equalf(t, http.StatusOK, status, "body: %s", got)
			detail := agentStatus(t, h)
			require.NotNil(t, detail.ProtocolStatus.RevocationReason)
			assert.Equal(t, reason, *detail.ProtocolStatus.RevocationReason)
		})
	}
	t.Run("cancel a registration", func(t *testing.T) {
		h, _, _ := issuanceServer(t, openTLog(t))
		status, got := lifecycle(t, h, "cancel", "")
		require.Equalf(t, http.StatusOK, status, "body: %s", got)
		assert.JSONEq(t, `{"id":"`+issuanceFQDN+`","status":"CANCELLED"}`, string(got))
		detail := agentStatus(t, h)
		assert.Equal(t, generated.RegistryStatusCANCELLED, detail.Status)
		assert.Equal(t, generated.ProtocolStatusREVOKED, detail.ProtocolStatus.State)
		status, again := lifecycle(t, h, "cancel", "")
		require.Equal(t, http.StatusOK, status)
		assert.JSONEq(t, string(got), string(again))
	})
	t.Run("revoke before the ISSUANCE is a cancel", func(t *testing.T) {
		h, _, _ := issuanceServer(t, openTLog(t))
		status, body := lifecycle(t, h, "revoke", revokeBody("keyCompromise"))
		require.Equalf(t, http.StatusOK, status, "body: %s", body)
		assert.JSONEq(t, `{"id":"`+issuanceFQDN+`","status":"CANCELLED"}`, string(body))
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
		assert.Equal(t, generated.RegistryStatusREADY, agentStatus(t, h).Status)
	})
	t.Run("waits for the ISSUANCE append, busy when the request ends first", func(t *testing.T) {
		busy := func(t *testing.T, codes ErrorCodes) *dnsid.RegistryAPIError {
			l := &heldLog{Log: openTLog(t), started: make(chan struct{}, 2), release: make(chan struct{})}
			h, r, _ := issuanceServerWith(t, l, codes)
			prepared, lr := prepare(t, h)
			resp, _ := postEntry(t, h, issuanceFQDN, "tlog/events", countersign(t, lr, prepared))
			require.Equal(t, http.StatusAccepted, resp.StatusCode)
			runRegistry(t, r)
			<-l.started
			ended, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cancel()
			status, body := lifecycleWith(t, ended, h, "revoke", revokeBody("cessationOfOperation"))

			waited := make(chan int)
			go func() {
				status, _ := lifecycle(t, h, "revoke", revokeBody("cessationOfOperation"))
				waited <- status
			}()
			close(l.release)
			assert.Equal(t, http.StatusOK, <-waited, "a revoke waits for the append and goes on")
			assert.Equal(t, generated.RegistryStatusREVOKED, agentStatus(t, h).Status)
			return sdkError(t, status, body)
		}
		e := busy(t, ErrorCodes{})
		assert.Equal(t, http.StatusConflict, e.StatusCode)
		assert.Equal(t, "submission_busy", e.Code)
		t.Run("legacy", func(t *testing.T) {
			assertRetrySame(t, busy(t, legacyCodes(t)), http.StatusConflict, "TLOG_SUBMISSION_BUSY", dnsid.SubmissionStatePending)
		})
	})
	t.Run("pending ISSUANCE the log cannot append", func(t *testing.T) {
		l := &flakyLog{Log: openTLog(t), appendErr: assert.AnError}
		h, _, _ := issuanceServer(t, l)
		prepared, lr := prepare(t, h)
		resp, _ := postEntry(t, h, issuanceFQDN, "tlog/events", countersign(t, lr, prepared))
		require.Equal(t, http.StatusAccepted, resp.StatusCode, "journaled and never appended")
		l.appendErr = assert.AnError
		status, body := lifecycle(t, h, "revoke", revokeBody("cessationOfOperation"))
		require.Equalf(t, http.StatusOK, status, "a revoke never waits on the log; body: %s", body)
		var got generated.LifecycleResponse
		require.NoError(t, json.Unmarshal(body, &got))
		assert.Equal(t, generated.RegistryStatusREVOKED, got.Status, "not CANCELLED: the ISSUANCE is queued")
		require.NotNil(t, got.StatusNote)
		assert.Equal(t, issuanceRevocationPendingNote, *got.StatusNote)
		assert.Equal(t, generated.RegistryStatusREVOKED, agentStatus(t, h).Status)
		page, _ := decodePage(t, list(t, h, nil))
		require.Len(t, page.Agents, 1)
		assert.Equal(t, generated.RegistryStatusREVOKED, page.Agents[0].Status, "the list reads the queue too")
	})
	t.Run("log does not answer", func(t *testing.T) {
		l := &flakyLog{Log: openTLog(t)}
		h, r, _ := issuanceServer(t, l)
		activateAgent(t, h, r)
		l.sizeErr = assert.AnError
		status, body := lifecycle(t, h, "revoke", revokeBody("cessationOfOperation"))
		require.Equalf(t, http.StatusOK, status, "body: %s", body)
		assert.Equal(t, generated.RegistryStatusREVOKED, agentStatus(t, h).Status)
	})
}

// TestRevokePending: when the REVOCATION append fails the revoke still
// answers 200 with the pending note, the agent is REVOKED, and a replay
// once the log answers clears the note.
func TestRevokePending(t *testing.T) {
	l := &flakyLog{Log: openTLog(t)}
	h, r, _ := issuanceServer(t, l)
	activateAgent(t, h, r)
	l.appendErr = assert.AnError
	status, body := lifecycle(t, h, "revoke", revokeBody("cessationOfOperation"))
	require.Equalf(t, http.StatusOK, status, "body: %s", body)
	var got generated.LifecycleResponse
	require.NoError(t, json.Unmarshal(body, &got))
	assert.Equal(t, generated.RegistryStatusREVOKED, got.Status)
	require.NotNil(t, got.StatusNote)
	assert.Equal(t, revocationPendingNote, *got.StatusNote)
	assert.Equal(t, generated.RegistryStatusREVOKED, agentStatus(t, h).Status)

	l.appendErr = nil
	status, body = lifecycle(t, h, "revoke", revokeBody("cessationOfOperation"))
	require.Equal(t, http.StatusOK, status)
	assert.JSONEq(t, `{"id":"`+issuanceFQDN+`","status":"REVOKED"}`, string(body))
}
