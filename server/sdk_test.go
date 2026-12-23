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
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/server/generated"
	"github.com/dnsid-ai/server/testkeys"
)

// The tests in this file call the server through dnsid-go's /v2 registry
// client, and check what the client makes of each answer.

// contractTransport checks each answer dnsid-go receives against the
// contract with checkContract, and records each request and status code.
type contractTransport struct {
	t        *testing.T
	next     http.RoundTripper
	requests []string
	statuses []int
}

func (c *contractTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := c.next.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	checkContract(c.t, req, resp)
	c.requests = append(c.requests, req.Method+" "+req.URL.Path)
	c.statuses = append(c.statuses, resp.StatusCode)
	return resp, nil
}

// last is the status code of the last answer dnsid-go received.
func (c *contractTransport) last() int {
	c.t.Helper()
	require.NotEmpty(c.t, c.statuses, "dnsid-go sent no request")
	return c.statuses[len(c.statuses)-1]
}

// since is the requests dnsid-go sent after the first n.
func (c *contractTransport) since(n int) []string {
	return append([]string(nil), c.requests[n:]...)
}

// sdkClient is dnsid-go's /v2 client of h, served on loopback, where
// dnsid-go needs no token.
func sdkClient(t *testing.T, h http.Handler) (*dnsid.HTTPRegistryClient, *contractTransport) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	transport := &contractTransport{t: t, next: srv.Client().Transport}
	client, err := dnsid.NewRegistryClientWithOptions(srv.URL,
		dnsid.WithRegistryAPI(dnsid.RegistryAPIV2),
		dnsid.WithRegistryHTTPClient(&http.Client{Transport: transport}))
	require.NoError(t, err)
	return client, transport
}

// sdkRefusal is err as dnsid-go's RegistryAPIError.
func sdkRefusal(t *testing.T, err error) *dnsid.RegistryAPIError {
	t.Helper()
	var apiErr *dnsid.RegistryAPIError
	require.ErrorAs(t, err, &apiErr, "dnsid-go surfaces the refusal")
	return apiErr
}

// TestCreateAgentWithSDK registers through dnsid-go's client, which
// checks the answer the way every SDK user will: the status, the identity
// and the publication configuration must satisfy it.
func TestCreateAgentWithSDK(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "example.test")
	client, transport := sdkClient(t, New(Deps{Authenticator: anonymous, Registry: r}))

	request := &dnsid.CreateAgentRequest{Name: "sdk", Domain: "sdk.agents.example.test", PublicKey: testkeys.JWK(t, "ed25519-a")}
	created, err := client.CreateAgent(t.Context(), request)
	require.NoError(t, err)
	assert.Equal(t, http.StatusCreated, transport.last())
	assert.Equal(t, "sdk.agents.example.test", created.Domain)
	assert.NotEmpty(t, created.ID, "the ID is the stream_id")
	assert.Equal(t, "PROVISIONING", created.Status)
	assert.Equal(t, "sdk", created.Name)
	assert.Equal(t, "example.test", created.PublicationConfig.GovernanceID)

	// The same registration again answers 200 with the first answer.
	again, err := client.CreateAgent(t.Context(), request)
	require.NoError(t, err, "dnsid-go accepts the 200")
	assert.Equal(t, http.StatusOK, transport.last())
	assert.Equal(t, created.ID, again.ID)

	// Another key at the name is another registration, so the SDK sees 409.
	_, err = client.CreateAgent(t.Context(), &dnsid.CreateAgentRequest{Domain: "sdk.agents.example.test", PublicKey: testkeys.JWK(t, "ed25519-b")})
	apiErr := sdkRefusal(t, err)
	assert.Equal(t, http.StatusConflict, apiErr.StatusCode)
	assert.Equal(t, "agent_exists", apiErr.Code)
}

// TestGetAgentWithSDK reads the status through dnsid-go's client and sees
// the 404 as the SDK reports it.
func TestGetAgentWithSDK(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "example.test")
	client, _ := sdkClient(t, New(Deps{Authenticator: anonymous, Registry: r}))
	created, err := client.CreateAgent(t.Context(), &dnsid.CreateAgentRequest{Name: "sdk", Domain: "sdk.agents.example.test", PublicKey: testkeys.JWK(t, "ed25519-a")})
	require.NoError(t, err)

	detail, err := client.GetAgentStatus(t.Context(), created.Domain)
	require.NoError(t, err)
	assert.Equal(t, created.ID, detail.ID)
	assert.Equal(t, created.Domain, detail.Domain)
	assert.Equal(t, "PROVISIONING", detail.Status)
	assert.Equal(t, "sdk", detail.Name)
	require.NotNil(t, detail.ProtocolStatus)
	assert.Equal(t, dnsidlog.AgentStateProvisioning, detail.ProtocolStatus.State)
	assert.WithinDuration(t, t0, detail.CreatedAt, 0)
	assert.Equal(t, created.PublicationConfig, detail.PublicationConfig, "the status reports the same publication configuration as the registration")

	_, err = client.GetAgentStatus(t.Context(), "nobody.agents.example.test")
	apiErr := sdkRefusal(t, err)
	assert.Equal(t, http.StatusNotFound, apiErr.StatusCode)
	assert.Equal(t, "not_found", apiErr.Code)
}

// TestListAgentsWithSDK pages through the list with dnsid-go's client,
// the way the CLI's agent list does, and sees every agent once.
func TestListAgentsWithSDK(t *testing.T) {
	r, store := newRegistry(t, "agents.example.test", "example.test")
	for _, fqdn := range []string{"b.agents.example.test", "a.agents.example.test", "c.agents.example.test"} {
		require.NoError(t, store.CreateAgent(t.Context(), registry.NewAgent(fqdn, t0)))
	}
	client, _ := sdkClient(t, New(Deps{Authenticator: anonymous, Registry: r}))

	var seen []string
	cursor := ""
	for range 5 {
		page, err := client.ListAgents(t.Context(), &dnsid.ListAgentsOptions{Limit: 2, Cursor: cursor})
		require.NoError(t, err)
		for _, a := range page.Agents {
			seen = append(seen, a.Domain)
			assert.Equal(t, "PENDING", a.Status)
			assert.WithinDuration(t, t0, a.CreatedAt, 0)
		}
		if cursor = page.NextCursor; cursor == "" {
			break
		}
	}
	assert.Equal(t, []string{"a.agents.example.test", "b.agents.example.test", "c.agents.example.test"}, seen)

	_, err := client.ListAgents(t.Context(), &dnsid.ListAgentsOptions{Cursor: "not-a-cursor"})
	apiErr := sdkRefusal(t, err)
	assert.Equal(t, http.StatusBadRequest, apiErr.StatusCode)
	assert.Equal(t, "invalid_cursor", apiErr.Code)
}

// TestIssuanceWithSDK activates an agent the way an SDK user does: dnsid-go
// prepares the ISSUANCE, the agent countersigns it, and dnsid-go submits it
// and, once it is logged, reads it as accepted from the status.
func TestIssuanceWithSDK(t *testing.T) {
	h, r, _ := issuanceServer(t, openTLog(t))
	client, transport := sdkClient(t, h)

	prepared, err := client.PrepareIssuance(t.Context(), issuanceFQDN, "")
	require.NoError(t, err)
	entry := countersign(t, entryLR(t, prepared.EntryBytes), prepared.EntryBytes)

	read, post := "GET /v2/agent/"+issuanceFQDN+"/status", "POST /v2/agent/"+issuanceFQDN+"/events"
	sent := len(transport.requests)
	queued, err := client.SubmitPreparedEvent(t.Context(), issuanceFQDN, entry, "", nil)
	require.NoError(t, err)
	assert.Equal(t, []string{read, post}, transport.since(sent), "dnsid-go reads the status, then posts")
	assert.Equal(t, http.StatusAccepted, transport.last())
	assert.Equal(t, dnsid.SubmissionStateSubmitting, queued.State)

	// While the entry is queued, the status names it, so dnsid-go sends nothing again.
	sent = len(transport.requests)
	again, err := client.SubmitPreparedEvent(t.Context(), issuanceFQDN, entry, "", nil)
	require.NoError(t, err)
	assert.Equal(t, []string{read}, transport.since(sent))
	assert.Equal(t, dnsid.SubmissionStateSubmitting, again.State)

	runRegistry(t, r)
	waitLogged(t, h)
	sent = len(transport.requests)
	accepted, err := client.SubmitPreparedEvent(t.Context(), issuanceFQDN, entry, "", nil)
	require.NoError(t, err)
	assert.Equal(t, []string{read}, transport.since(sent), "dnsid-go reads the entry at the chain head")
	assert.Equal(t, dnsid.SubmissionStateAccepted, accepted.State)
	require.NotNil(t, accepted.Index)
	status := agentStatus(t, h)
	assert.Equal(t, status.ChainHead.Index, *accepted.Index)
	assert.Equal(t, generated.AgentStateACTIVE, status.State)
}

// TestRefusedSubmissionWithSDK submits bytes the server refuses, and sees
// dnsid-go report them as rejected with the server's code.
func TestRefusedSubmissionWithSDK(t *testing.T) {
	t.Run("an entry the agent did not countersign", func(t *testing.T) {
		h, _, _ := issuanceServer(t, openTLog(t))
		client, transport := sdkClient(t, h)
		prepared, err := client.PrepareIssuance(t.Context(), issuanceFQDN, "")
		require.NoError(t, err)

		result, err := client.SubmitPreparedEvent(t.Context(), issuanceFQDN, prepared.EntryBytes, "", nil)
		require.NoError(t, err)
		assert.Contains(t, transport.statuses, http.StatusUnprocessableEntity)
		assert.Equal(t, dnsid.SubmissionStateRejected, result.State)
		assert.Equal(t, "signature_invalid", result.ErrorCode)
	})
	t.Run("an entry of a cancelled agent", func(t *testing.T) {
		h, _, _ := issuanceServer(t, openTLog(t))
		client, transport := sdkClient(t, h)
		prepared, err := client.PrepareIssuance(t.Context(), issuanceFQDN, "")
		require.NoError(t, err)
		entry := countersign(t, entryLR(t, prepared.EntryBytes), prepared.EntryBytes)
		_, err = client.CancelAgent(t.Context(), issuanceFQDN, agentStatusID(t, client))
		require.NoError(t, err)

		sent := len(transport.requests)
		result, err := client.SubmitPreparedEvent(t.Context(), issuanceFQDN, entry, "", nil)
		require.NoError(t, err)
		assert.Equal(t, []string{"GET /v2/agent/" + issuanceFQDN + "/status"}, transport.since(sent), "dnsid-go posts nothing for a name that is gone")
		assert.Equal(t, dnsid.SubmissionStateRejected, result.State)
		assert.Equal(t, "not_found", result.ErrorCode)
	})
}

// agentStatusID is the stream_id dnsid-go reads for the issuance agent.
func agentStatusID(t *testing.T, client *dnsid.HTTPRegistryClient) string {
	t.Helper()
	detail, err := client.GetAgentStatus(t.Context(), issuanceFQDN)
	require.NoError(t, err)
	return detail.ID
}

// TestKeyRotationWithSDK rotates an active agent's key through dnsid-go: it
// prepares the KEY_ROTATION, both keys sign it, and dnsid-go submits it and
// reads it as accepted, naming the new key.
func TestKeyRotationWithSDK(t *testing.T) {
	h, r, _ := issuanceServer(t, openTLog(t))
	activateAgent(t, h, r)
	client, transport := sdkClient(t, h)

	prepared, err := client.PrepareKeyRotation(t.Context(), issuanceFQDN, &dnsid.KeyRotationPreparationRequest{
		PreviousKeyID: testkeys.Thumbprint(t, "ed25519-a"), PublicKey: testkeys.JWK(t, "ed25519-c"),
	}, "")
	require.NoError(t, err)
	entry := signRotation(t, prepared.EntryBytes, "ed25519-a-private", "ed25519-c-private", nil)

	queued, err := client.SubmitPreparedEvent(t.Context(), issuanceFQDN, entry, "", nil)
	require.NoError(t, err)
	assert.Equal(t, http.StatusAccepted, transport.last())
	assert.Equal(t, dnsid.SubmissionStateSubmitting, queued.State)

	require.Eventually(t, func() bool {
		head := agentStatus(t, h).ChainHead
		return head != nil && head.Type == generated.LogEventTypeKEYROTATION
	}, 5*time.Second, 10*time.Millisecond)
	accepted, err := client.SubmitPreparedEvent(t.Context(), issuanceFQDN, entry, "", nil)
	require.NoError(t, err)
	assert.Equal(t, dnsid.SubmissionStateAccepted, accepted.State)
	assert.Equal(t, testkeys.Thumbprint(t, "ed25519-c"), accepted.KeyID, "the new key's kid")
	require.NotNil(t, accepted.Index)
	assert.Equal(t, agentStatus(t, h).ChainHead.Index, *accepted.Index)
}

// TestES256WithSDK registers an agent with an ES256 key through dnsid-go
// and has its countersigned ISSUANCE accepted, then rotates the
// Ed25519 agent to an ES256 key and back, each rotation signed with both
// keys whatever their algorithms.
func TestES256WithSDK(t *testing.T) {
	t.Run("register", func(t *testing.T) {
		h, _, _ := issuanceServer(t, openTLog(t))
		client, transport := sdkClient(t, h)
		const fqdn = "cdcdcdcdcdcdcdcd.agents.example.test"
		_, err := client.CreateAgent(t.Context(), &dnsid.CreateAgentRequest{Domain: fqdn, PublicKey: testkeys.JWK(t, "p256-a")})
		require.NoError(t, err)
		prepared, err := client.PrepareIssuance(t.Context(), fqdn, "")
		require.NoError(t, err)
		lr, err := c2sptlog.New(entryLR(t, prepared.EntryBytes))
		require.NoError(t, err)
		event, err := lr.ParsePreparedEvent(prepared.EntryBytes)
		require.NoError(t, err)
		event, err = lr.SignPreparedEvent(t.Context(), event, c2sptlog.SignerOperationalCountersignature, fixtureProvider(t, "p256-a-private"))
		require.NoError(t, err)
		entry, err := lr.PreparedEntryBytes(t.Context(), event)
		require.NoError(t, err)
		queued, err := client.SubmitPreparedEvent(t.Context(), fqdn, entry, "", nil)
		require.NoError(t, err)
		assert.Equal(t, http.StatusAccepted, transport.last(), "the ES256 countersignature verifies")
		assert.Equal(t, dnsid.SubmissionStateSubmitting, queued.State)
	})

	t.Run("rotate", func(t *testing.T) {
		h, r, _ := issuanceServer(t, openTLog(t))
		activateAgent(t, h, r)
		client, _ := sdkClient(t, h)
		for seq, keys := range [][2]string{{"ed25519-a", "p256-a"}, {"p256-a", "ed25519-c"}} {
			previous, next := keys[0], keys[1]
			prepared, err := client.PrepareKeyRotation(t.Context(), issuanceFQDN, &dnsid.KeyRotationPreparationRequest{
				PreviousKeyID: testkeys.Thumbprint(t, previous), PublicKey: testkeys.JWK(t, next),
			}, "")
			require.NoError(t, err, next)
			entry := signRotation(t, prepared.EntryBytes, previous+"-private", next+"-private", nil)
			_, err = client.SubmitPreparedEvent(t.Context(), issuanceFQDN, entry, "", nil)
			require.NoError(t, err, next)
			require.Eventually(t, func() bool {
				head := agentStatus(t, h).ChainHead
				return head != nil && head.Seq == uint64(seq+1)
			}, 5*time.Second, 10*time.Millisecond, next)
			accepted, err := client.SubmitPreparedEvent(t.Context(), issuanceFQDN, entry, "", nil)
			require.NoError(t, err, next)
			assert.Equal(t, testkeys.Thumbprint(t, next), accepted.KeyID, "the new key's kid")
		}
	})
}

// TestLifecycleWithSDK revokes, retires and cancels through dnsid-go,
// which names the agent by the stream_id it saved.
func TestLifecycleWithSDK(t *testing.T) {
	t.Run("revoke", func(t *testing.T) {
		h, r, _ := issuanceServer(t, openTLog(t))
		client, transport := sdkClient(t, h)
		id := agentStatus(t, h).StreamId
		revoke := &dnsid.RevokeAgentRequest{AgentID: id, Reason: dnsid.RegistryRevocationReasonOwnerRequest}

		_, err := client.RevokeAgent(t.Context(), issuanceFQDN, revoke)
		apiErr := sdkRefusal(t, err)
		assert.Equal(t, http.StatusConflict, apiErr.StatusCode, "nothing is submitted, so there is nothing to revoke")
		assert.Equal(t, "wrong_state", apiErr.Code)

		activateAgent(t, h, r)
		revoked, err := client.RevokeAgent(t.Context(), issuanceFQDN, revoke)
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, transport.last())
		assert.Equal(t, id, revoked.ID)
		assert.Equal(t, "REVOKED", revoked.Status)
		status := agentStatus(t, h)
		require.NotNil(t, status.RevocationReason)
		assert.Equal(t, generated.RevocationReasonCessationOfOperation, *status.RevocationReason, "dnsid-go sends the specification's code")
	})
	t.Run("retire", func(t *testing.T) {
		h, r, _ := issuanceServer(t, openTLog(t))
		client, _ := sdkClient(t, h)
		activateAgent(t, h, r)
		id := agentStatus(t, h).StreamId

		retired, err := client.RetireAgent(t.Context(), issuanceFQDN, &dnsid.RetireAgentRequest{AgentID: id})
		require.NoError(t, err)
		assert.Equal(t, id, retired.ID)
		assert.Equal(t, "RETIRED", retired.Status)
		assert.Equal(t, generated.AgentStateRETIRED, agentStatus(t, h).State)
	})
	t.Run("cancel", func(t *testing.T) {
		h, _, _ := issuanceServer(t, openTLog(t))
		client, transport := sdkClient(t, h)
		old := agentStatus(t, h).StreamId

		cancelled, err := client.CancelAgent(t.Context(), issuanceFQDN, old)
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, transport.last())
		assert.Equal(t, old, cancelled.ID)

		// The cancel deleted the agent, so the same cancel is 404, which
		// dnsid-go takes as done.
		_, err = client.CancelAgent(t.Context(), issuanceFQDN, old)
		require.NoError(t, err)
		assert.Equal(t, http.StatusNotFound, transport.last())

		// A cancel of the old stream after the name is registered again
		// is refused, and the new agent stays.
		created, err := client.CreateAgent(t.Context(), &dnsid.CreateAgentRequest{Domain: issuanceFQDN, PublicKey: testkeys.JWK(t, "ed25519-b")})
		require.NoError(t, err)
		require.NotEqual(t, old, created.ID)
		_, err = client.CancelAgent(t.Context(), issuanceFQDN, old)
		apiErr := sdkRefusal(t, err)
		assert.Equal(t, http.StatusConflict, apiErr.StatusCode)
		assert.Equal(t, "stream_moved", apiErr.Code)
		assert.Equal(t, created.ID, agentStatus(t, h).StreamId)
	})
}
