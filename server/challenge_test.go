package server

import (
	"encoding/base64"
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

	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/server/generated"
	"github.com/dnsid-ai/server/sqlite"
)

// sign is the signature the challenge route takes: base64url without
// padding over the nonce's bytes, by the key provider's active key.
func sign(t *testing.T, keys *dnsid.LocalKeyProvider, nonce string) string {
	t.Helper()
	sig, err := keys.Sign([]byte(nonce))
	require.NoError(t, err)
	return base64.RawURLEncoding.EncodeToString(sig.Signature)
}

// provision registers an agent at domain through the create route with a
// fresh key and returns the key provider and the nonce the registry
// issued.
func provision(t *testing.T, h http.Handler, store *sqlite.Store, domain string) (*dnsid.LocalKeyProvider, string) {
	t.Helper()
	keys := dnsid.GenerateEd25519KeyProvider()
	key, err := json.Marshal(keys.JWK())
	require.NoError(t, err)
	resp := create(t, h, `{"domain":"`+domain+`","public_key":`+string(key)+`}`)
	resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	agent, err := store.GetAgent(t.Context(), domain)
	require.NoError(t, err)
	require.NotNil(t, agent.Challenge)
	return keys, agent.Challenge.Nonce
}

// answer posts body to the challenge route of the agent at fqdn.
func answer(t *testing.T, h http.Handler, fqdn, body string) *http.Response {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/"+fqdn+"/challenge", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	return serve(t, h, req)
}

// challengeBody is the contract's ChallengeRequest as JSON text.
func challengeBody(nonce, signature string) string {
	b, _ := json.Marshal(map[string]string{"nonce": nonce, "signature": signature})
	return string(b)
}

// wantProvisioning checks the agent is still PROVISIONING with the nonce
// it was issued, so a refused answer changed nothing.
func wantProvisioning(t *testing.T, store *sqlite.Store, fqdn, nonce string) {
	t.Helper()
	agent, err := store.GetAgent(t.Context(), fqdn)
	require.NoError(t, err)
	assert.Equal(t, dnsidlog.AgentStateProvisioning, agent.State)
	require.NotNil(t, agent.Challenge, "the challenge is gone")
	assert.Equal(t, nonce, agent.Challenge.Nonce)
}

// TestSubmitChallenge is the done-when check of step 2.4 on the server
// side: the right answer is 202 with no body, the agent is ACTIVE in the
// store with its challenge cleared, and the status route reports READY
// and ACTIVE with no challenge fields.
func TestSubmitChallenge(t *testing.T) {
	now := t0
	r, store := newRegistryWithClock(t, "agents.example.test", "", func() time.Time { return now })
	h := New(Deps{Authenticator: Anonymous{}, Registry: r})
	const fqdn = "alice.agents.example.test"
	keys, nonce := provision(t, h, store, fqdn)
	now = t0.Add(time.Minute)

	resp := answer(t, h, "ALICE.Agents.Example.Test.", challengeBody(nonce, sign(t, keys, nonce)))
	defer resp.Body.Close()
	require.Equal(t, http.StatusAccepted, resp.StatusCode)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Empty(t, body, "202 carries no body")

	agent, err := store.GetAgent(t.Context(), fqdn)
	require.NoError(t, err)
	assert.Equal(t, dnsidlog.AgentStateActive, agent.State)
	assert.WithinDuration(t, now, agent.LastTransitionAt, 0)
	require.NotNil(t, agent.Challenge, "the challenge is kept as the accepted answer")
	assert.Equal(t, nonce, agent.Challenge.Nonce)

	detail, raw := decodeDetail(t, getStatus(t, h, fqdn))
	assert.Equal(t, generated.RegistryStatusREADY, detail.Status)
	require.NotNil(t, detail.ProtocolStatus)
	assert.Equal(t, generated.ProtocolStatusACTIVE, detail.ProtocolStatus.State)
	assert.WithinDuration(t, now, detail.ProtocolStatus.LastTransitionAt, 0)
	assert.WithinDuration(t, t0, detail.CreatedAt, 0)
	assert.WithinDuration(t, now, detail.UpdatedAt, 0)
	assert.NotContains(t, raw, "challenge")
	assert.NotContains(t, raw, "challenge_expires_at")
}

// TestSubmitChallengeRefusals is every refusal while the agent is
// PROVISIONING, each with its status and code, none moving the agent or
// touching its challenge; then the replay after the right answer.
func TestSubmitChallengeRefusals(t *testing.T) {
	r, store := newRegistry(t, "agents.example.test", "")
	h := New(Deps{Authenticator: Anonymous{}, Registry: r})
	const fqdn = "alice.agents.example.test"
	keys, nonce := provision(t, h, store, fqdn)
	other := dnsid.GenerateEd25519KeyProvider()
	right := sign(t, keys, nonce)
	wrongNonce := "bm90LXRoZS1ub25jZQ"

	cases := map[string]struct {
		fqdn   string
		body   string
		status int
		code   string
	}{
		"unknown agent":     {"nobody.agents.example.test", challengeBody(nonce, right), http.StatusNotFound, "not_found"},
		"not a name":        {"not%20a%20name", challengeBody(nonce, right), http.StatusNotFound, "not_found"},
		"wrong nonce":       {fqdn, challengeBody(wrongNonce, sign(t, keys, wrongNonce)), http.StatusBadRequest, "challenge_not_found"},
		"empty nonce":       {fqdn, challengeBody("", sign(t, keys, "")), http.StatusBadRequest, "challenge_not_found"},
		"wrong key":         {fqdn, challengeBody(nonce, sign(t, other, nonce)), http.StatusBadRequest, "signature_verification_failed"},
		"signature garbage": {fqdn, challengeBody(nonce, "!!!"), http.StatusBadRequest, "signature_verification_failed"},
		"signature short":   {fqdn, challengeBody(nonce, "AAAA"), http.StatusBadRequest, "signature_verification_failed"},
		"empty signature":   {fqdn, challengeBody(nonce, ""), http.StatusBadRequest, "signature_verification_failed"},
		// The signature's shape is checked before the agent is looked up.
		"unknown agent, signature garbage": {"nobody.agents.example.test", challengeBody(nonce, "!!!"), http.StatusBadRequest, "signature_verification_failed"},
		// The document refuses these before the handler runs.
		"missing nonce":      {fqdn, `{"signature":"` + right + `"}`, http.StatusBadRequest, "bad_request"},
		"missing signature":  {fqdn, `{"nonce":"` + nonce + `"}`, http.StatusBadRequest, "bad_request"},
		"nonce not a string": {fqdn, `{"nonce":1,"signature":"` + right + `"}`, http.StatusBadRequest, "bad_request"},
		"not json":           {fqdn, `answer`, http.StatusBadRequest, "bad_request"},
		"empty body":         {fqdn, ``, http.StatusBadRequest, "bad_request"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			resp := answer(t, h, tc.fqdn, tc.body)
			defer resp.Body.Close()
			require.Equal(t, tc.status, resp.StatusCode)
			body := decodeError(t, resp)
			assert.Equal(t, tc.code, body.Error)
			assert.NotEmpty(t, body.Message)
			wantProvisioning(t, store, fqdn, nonce)
		})
	}
	t.Run("no authenticator", func(t *testing.T) {
		resp := answer(t, New(Deps{Registry: r}), fqdn, challengeBody(nonce, right))
		defer resp.Body.Close()
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
		wantProvisioning(t, store, fqdn, nonce)
	})
	t.Run("no registry", func(t *testing.T) {
		resp := answer(t, New(Deps{Authenticator: Anonymous{}}), fqdn, challengeBody(nonce, right))
		defer resp.Body.Close()
		assert.Equal(t, http.StatusInternalServerError, resp.StatusCode)
		assert.Equal(t, "internal", decodeError(t, resp).Error)
	})

	accepted := answer(t, h, fqdn, challengeBody(nonce, right))
	accepted.Body.Close()
	require.Equal(t, http.StatusAccepted, accepted.StatusCode, "the right answer after the refusals")

	t.Run("replay is accepted again", func(t *testing.T) {
		resp := answer(t, h, fqdn, challengeBody(nonce, right))
		defer resp.Body.Close()
		require.Equal(t, http.StatusAccepted, resp.StatusCode)
		agent, err := store.GetAgent(t.Context(), fqdn)
		require.NoError(t, err)
		assert.Equal(t, dnsidlog.AgentStateActive, agent.State)
	})
	t.Run("another answer after activation", func(t *testing.T) {
		for name, body := range map[string]string{
			"wrong nonce": challengeBody(wrongNonce, sign(t, keys, wrongNonce)),
			"wrong key":   challengeBody(nonce, sign(t, other, nonce)),
		} {
			resp := answer(t, h, fqdn, body)
			require.Equal(t, http.StatusConflict, resp.StatusCode, name)
			got := decodeError(t, resp)
			resp.Body.Close()
			assert.Equal(t, "agent_not_in_verification", got.Error, name)
			assert.Contains(t, got.Message, "READY", name)
		}
	})
}

// TestSubmitChallengeExpired moves the clock past the challenge's expiry:
// the right answer is refused with challenge_expired and the agent stays
// PROVISIONING, still reporting the expired challenge on the status route.
func TestSubmitChallengeExpired(t *testing.T) {
	now := t0
	r, store := newRegistryWithClock(t, "agents.example.test", "", func() time.Time { return now })
	h := New(Deps{Authenticator: Anonymous{}, Registry: r})
	const fqdn = "alice.agents.example.test"
	keys, nonce := provision(t, h, store, fqdn)
	right := sign(t, keys, nonce)

	now = t0.Add(registry.DefaultChallengeTTL)
	resp := answer(t, h, fqdn, challengeBody(nonce, right))
	defer resp.Body.Close()
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.Equal(t, "challenge_expired", decodeError(t, resp).Error)
	wantProvisioning(t, store, fqdn, nonce)
	detail, _ := decodeDetail(t, getStatus(t, h, fqdn))
	require.NotNil(t, detail.ChallengeExpiresAt)
	assert.False(t, detail.ChallengeExpiresAt.After(now), "the status route shows the challenge has expired")

	// A second before the expiry it would have been accepted.
	now = t0.Add(registry.DefaultChallengeTTL - time.Second)
	accepted := answer(t, h, fqdn, challengeBody(nonce, right))
	accepted.Body.Close()
	assert.Equal(t, http.StatusAccepted, accepted.StatusCode)
}

// TestSubmitChallengeWithSDK answers through dnsid-go's client, the way an
// agent does: register, read the challenge from the status, sign it, send
// it, and see READY. The same answer again is accepted again, and a
// refusal surfaces as the SDK reports one.
func TestSubmitChallengeWithSDK(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "example.test")
	srv := httptest.NewServer(New(Deps{Authenticator: Anonymous{}, Registry: r}))
	defer srv.Close()
	client, err := dnsid.NewRegistryClientWithOptions(srv.URL, dnsid.WithRegistryHTTPClient(srv.Client()))
	require.NoError(t, err)
	keys := dnsid.GenerateEd25519KeyProvider()
	created, err := client.CreateAgent(t.Context(), &dnsid.CreateAgentRequest{Managed: true, PublicKey: keys.JWK()})
	require.NoError(t, err)
	detail, err := client.GetAgentStatus(t.Context(), created.Domain)
	require.NoError(t, err)
	require.NotEmpty(t, detail.Challenge)

	req := &dnsid.ChallengeRequest{Nonce: detail.Challenge, Signature: sign(t, keys, detail.Challenge)}
	require.NoError(t, client.SubmitChallenge(t.Context(), created.Domain, req))

	detail, err = client.GetAgentStatus(t.Context(), created.Domain)
	require.NoError(t, err)
	assert.Equal(t, "READY", detail.Status)
	require.NotNil(t, detail.ProtocolStatus)
	assert.Equal(t, dnsidlog.AgentStateActive, detail.ProtocolStatus.State)
	assert.NoError(t, detail.ProtocolStatus.Validate())
	assert.Empty(t, detail.Challenge)
	assert.Nil(t, detail.ChallengeExpiresAt)

	require.NoError(t, client.SubmitChallenge(t.Context(), created.Domain, req), "the accepted answer again")

	err = client.SubmitChallenge(t.Context(), created.Domain, &dnsid.ChallengeRequest{Nonce: "another", Signature: sign(t, keys, "another")})
	var apiErr *dnsid.RegistryAPIError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, http.StatusConflict, apiErr.StatusCode)
	assert.Equal(t, "agent_not_in_verification", apiErr.Code)
}
