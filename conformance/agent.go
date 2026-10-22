package conformance

import (
	"encoding/json"
	"fmt"
	"net/url"

	"github.com/cucumber/godog"
	dnsid "github.com/dnsid-ai/dnsid-go"
)

// codeSelfManagedDisabled is the registry's stable code for a registration
// it refuses because the agent would host its own documents. A target
// that answers it lacks what the scenario needs, so the scenario is
// skipped, as conformance.md says.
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
// was none: godog's skip when the registry says it lacks the feature, the
// *apiError otherwise.
func refusal(status int, body map[string]any) error {
	code, _ := body["error"].(string)
	message, _ := body["message"].(string)
	if code == codeSelfManagedDisabled {
		return fmt.Errorf("%w: %s: %s", godog.ErrSkip, code, message)
	}
	return &apiError{Status: status, Code: code, Message: message}
}

// agent is the runner playing one agent: the operational key it holds
// through dnsid-go and what the registry called it once it is registered.
type agent struct {
	keys   *dnsid.LocalKeyProvider
	id     string
	domain string
}

// newAgent generates a fresh operational key. Every scenario registers a
// new agent, so nothing a previous run left behind at the target matters.
func newAgent() *agent {
	return &agent{keys: dnsid.GenerateEd25519KeyProvider()}
}

// publicJWK is the operational public key as the request carries it.
func (a *agent) publicJWK() (json.RawMessage, error) {
	key := a.keys.JWK()
	if key == nil {
		return nil, fmt.Errorf("the key provider has no active key")
	}
	raw, err := json.Marshal(key)
	if err != nil {
		return nil, fmt.Errorf("encoding the public JWK: %w", err)
	}
	return raw, nil
}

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

// statusPath is the reference API's status route for an agent.
func statusPath(fqdn string) string {
	return "/api/v1/agent/" + url.PathEscape(fqdn) + "/status"
}
