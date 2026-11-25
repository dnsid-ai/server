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

package conformance

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/lestrrat-go/jwx/v3/jwk"

	dnsidcrypto "github.com/dnsid-ai/server/crypto"
)

// codeSelfManagedDisabled is the registry's stable code for a registration
// it refuses because the agent would host its own documents. A target
// that answers it lacks what the scenario needs, so the scenario is
// skipped, as conformance.md says. On any other route the code means
// nothing and the refusal is a plain failure.
const codeSelfManagedDisabled = "self_managed_disabled"

// apiError is the one error shape of the reference API: a stable code
// under "error" and a message.
type apiError struct {
	Status  int
	Code    string
	Message string
}

func (e *apiError) Error() string {
	if e.Code == "" {
		return fmt.Sprintf("HTTP %d with no error code in the body", e.Status)
	}
	return fmt.Sprintf("HTTP %d %s: %s", e.Status, e.Code, e.Message)
}

// refusal reads a non-2xx answer from its decoded body, nil when there
// was none.
func refusal(status int, body map[string]any) *apiError {
	code, _ := body["error"].(string)
	message, _ := body["message"].(string)
	return &apiError{Status: status, Code: code, Message: message}
}

// agent is the runner playing one agent: the operational key it holds
// through dnsid-go and what the registry called it once it is registered.
// With noKID set, the key is sent without its kid, the way a client that
// does not name its keys would send it; the registry then names it.
type agent struct {
	keys   *dnsid.LocalKeyProvider
	noKID  bool
	id     string
	domain string
	// logRef is the publication_config.log_ref its registration answered.
	logRef string
}

// newAgent generates a fresh operational key. Every scenario registers a
// new agent, so nothing a previous run left behind at the target matters.
func newAgent() *agent {
	return &agent{keys: dnsid.GenerateEd25519KeyProvider()}
}

// publicJWK is the operational public key as the request carries it:
// dnsid-go's JWK, with its kid removed when the agent sends none.
func (a *agent) publicJWK() (json.RawMessage, error) {
	key := a.keys.JWK()
	if key == nil {
		return nil, fmt.Errorf("the key provider has no active key")
	}
	raw, err := json.Marshal(key)
	if err != nil {
		return nil, fmt.Errorf("encoding the public JWK: %w", err)
	}
	if !a.noKID {
		return raw, nil
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return nil, fmt.Errorf("decoding the public JWK: %w", err)
	}
	delete(members, "kid")
	if raw, err = json.Marshal(members); err != nil {
		return nil, fmt.Errorf("encoding the public JWK without its kid: %w", err)
	}
	return raw, nil
}

// jwkThumbprint is the RFC 7638 thumbprint of kp's active key: how a
// served key is matched to the one the runner holds, whatever kid either
// carries.
func jwkThumbprint(kp *dnsid.LocalKeyProvider) (string, error) {
	key := kp.JWK()
	if key == nil {
		return "", errors.New("the key provider has no active key")
	}
	var pub ed25519.PublicKey
	if err := jwk.Export(key, &pub); err != nil {
		return "", fmt.Errorf("exporting the active key: %w", err)
	}
	return dnsidcrypto.Thumbprint(pub), nil
}

// thumbprint is the RFC 7638 thumbprint of the agent's operational key.
func (a *agent) thumbprint() (string, error) { return jwkThumbprint(a.keys) }

// registerBody is the registration request the way dnsid-go sends it:
// managed, with the operational public key, and no domain, so the
// registry assigns a name under its zone.
func (a *agent) registerBody() (map[string]any, error) {
	key, err := a.publicJWK()
	if err != nil {
		return nil, err
	}
	return map[string]any{"managed": true, "public_key": key, "name": "conformance"}, nil
}

// registerPath is the reference API's registration route.
const registerPath = "/api/v1/agent"

// statusPath is the reference API's status route for an agent.
func statusPath(fqdn string) string {
	return "/api/v1/agent/" + url.PathEscape(fqdn) + "/status"
}
