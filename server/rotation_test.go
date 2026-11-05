package server

import (
	"encoding/json"
	"net/http"
	"testing"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/testkeys"
)

// rotationBody is a prepare request naming previous and sending the
// fixture key of that name.
func rotationBody(t *testing.T, previous, key string) []byte {
	t.Helper()
	body, err := json.Marshal(map[string]any{"previous_key_id": previous, "public_key": testkeys.JWK(t, key)})
	require.NoError(t, err)
	return body
}

// TestPrepareKeyRotationRoute: an ACTIVE agent gets 200 with the
// KEY_ROTATION entry's bytes, never cached and with no log reference
// header, and the agent's status is unchanged.
func TestPrepareKeyRotationRoute(t *testing.T) {
	l := openTLog(t)
	h, r, _ := issuanceServer(t, l)
	activateAgent(t, h, r)
	before := agentStatus(t, h)

	resp, body := postEntry(t, h, issuanceFQDN, "key-rotation/prepare", "any-key", rotationBody(t, testkeys.Thumbprint(t, "ed25519-a"), "ed25519-c"))
	require.Equalf(t, http.StatusOK, resp.StatusCode, "body: %s", body)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
	assert.Empty(t, resp.Header.Get("DNSID-Log-Reference"))
	lr := entryLR(t, body)
	assert.Equal(t, before.PublicationConfig.LogRef, lr)
	client, err := c2sptlog.New(lr)
	require.NoError(t, err)
	prepared, err := client.ParsePreparedEvent(body)
	require.NoError(t, err, "dnsid-go accepts the body as a prepared entry")
	event, err := prepared.Event()
	require.NoError(t, err)
	assert.Equal(t, dnsidlog.LogEventKeyRotation, event.Type)
	assert.Equal(t, testkeys.Thumbprint(t, "ed25519-a"), event.PreviousOperationalThumbprint)
	assert.Equal(t, testkeys.Thumbprint(t, "ed25519-c"), event.NewOperationalThumbprint)
	assert.Equal(t, before, agentStatus(t, h), "the status is unchanged")
}

// TestPrepareKeyRotationRefused maps each refusal to its status and code.
func TestPrepareKeyRotationRefused(t *testing.T) {
	current := testkeys.Thumbprint(t, "ed25519-a")
	cases := []struct {
		name     string
		active   bool
		fqdn     string
		body     []byte
		status   int
		code     string
		contains string
	}{
		{name: "not active", body: rotationBody(t, current, "ed25519-c"), status: http.StatusConflict, code: "wrong_state", contains: "PROVISIONING"},
		{name: "another previous key", active: true, body: rotationBody(t, testkeys.Thumbprint(t, "ed25519-b"), "ed25519-c"), status: http.StatusConflict, code: "wrong_state", contains: current},
		{name: "the current key", active: true, body: rotationBody(t, current, "ed25519-a"), status: http.StatusBadRequest, code: "invalid_public_key"},
		{name: "X25519", active: true, body: rotationBody(t, current, "x25519"), status: http.StatusBadRequest, code: "invalid_public_key"},
		{name: "P-256", active: true, body: rotationBody(t, current, "p256"), status: http.StatusBadRequest, code: "invalid_public_key"},
		{name: "a private key", active: true, body: rotationBody(t, current, "ed25519-c-private"), status: http.StatusBadRequest, code: "invalid_public_key"},
		{name: "unknown name", fqdn: "cdcdcdcdcdcdcdcd.agents.example.test", body: rotationBody(t, current, "ed25519-c"), status: http.StatusNotFound, code: "not_found"},
		{name: "no public_key", active: true, body: []byte(`{"previous_key_id":"` + current + `"}`), status: http.StatusBadRequest, code: "bad_request"},
		{name: "no previous_key_id", active: true, body: []byte(`{"public_key":` + string(testkeys.JWK(t, "ed25519-c")) + `}`), status: http.StatusBadRequest, code: "bad_request"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h, r, _ := issuanceServer(t, openTLog(t))
			if c.active {
				activateAgent(t, h, r)
			}
			fqdn := issuanceFQDN
			if c.fqdn != "" {
				fqdn = c.fqdn
			}
			resp, body := postEntry(t, h, fqdn, "key-rotation/prepare", "", c.body)
			require.Equalf(t, c.status, resp.StatusCode, "body: %s", body)
			got := errorBody(t, body)
			assert.Equal(t, c.code, got.Error)
			assert.Contains(t, got.Message, c.contains)
		})
	}
}
