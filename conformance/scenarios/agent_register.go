package scenarios

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"

	"github.com/dnsid-ai/server/conformance"
)

// Status names the reference API uses, as dnsid-go names them. VERIFICATION
// is the registry's PROVISIONING: the agent is registered and has a
// challenge to answer.
const statusVerification = "VERIFICATION"

// stateProvisioning is the specification's name for the same state, which
// the reference API carries under protocolStatus.
const stateProvisioning = "PROVISIONING"

// codeSelfManagedDisabled is the registry's stable code for a registration
// it refuses because the agent would host its own documents. A target
// that answers it does not offer what the scenario needs, so the scenario
// reports PRECONDITION rather than FAIL, as conformance.md says.
const codeSelfManagedDisabled = "self_managed_disabled"

// codeNotFound is the registry's stable code for an agent it does not
// hold.
const codeNotFound = "not_found"

// unknownAgent is a name no registry can hold: .invalid is reserved by RFC
// 6761 and is under no managed zone.
const unknownAgent = "no-such-agent.invalid"

// apiError is the one error shape of the reference API: a stable code
// under "error" and a message.
type apiError struct {
	Status  int
	Code    string `json:"error"`
	Message string `json:"message"`
}

func (e *apiError) Error() string {
	if e.Code == "" {
		return fmt.Sprintf("HTTP %d with no error code in the body", e.Status)
	}
	return fmt.Sprintf("HTTP %d %s: %s", e.Status, e.Code, e.Message)
}

// refusal turns a non-2xx answer into an error: a PreconditionError when
// the registry says it lacks the feature, an *apiError otherwise.
func refusal(what string, status int, body []byte) error {
	apiErr := &apiError{Status: status}
	_ = json.Unmarshal(body, apiErr)
	if apiErr.Code == codeSelfManagedDisabled {
		return conformance.Preconditionf(codeSelfManagedDisabled, "%s: %s", what, apiErr.Message)
	}
	return fmt.Errorf("%s returned %w", what, apiErr)
}

// agent is the runner playing one agent: the operational key it holds
// through dnsid-go, what the registry called it once it is registered, and
// the challenge it has to answer. Nothing reads the challenge yet; the
// agent-challenge scenario of step 2.4 answers it. The spec suite takes
// the registered name from here when it runs in the same invocation, as
// conformance.md describes.
type agent struct {
	keys      *dnsid.LocalKeyProvider
	id        string
	domain    string
	challenge string
}

// newAgent generates a fresh operational key. Every run registers a new
// agent, so nothing a previous run left behind at the target matters.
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

// createdAgent is the scenario's own view of the registration answer.
type createdAgent struct {
	ID        string `json:"id"`
	Domain    string `json:"domain"`
	Status    string `json:"status"`
	StatusURL string `json:"status_url"`
}

// register creates a managed agent at the registry the way dnsid-go does:
// managed, with the operational public key, and no domain, so the
// registry assigns a name under its zone. It records the id and the name
// the registry gave.
func (a *agent) register(ctx context.Context, t *conformance.Target) error {
	key, err := a.publicJWK()
	if err != nil {
		return err
	}
	const what = "POST /api/v1/agent"
	body := map[string]any{"managed": true, "public_key": key, "name": "conformance"}
	status, raw, err := t.Post(ctx, "/api/v1/agent", body)
	if err != nil {
		return err
	}
	if status != http.StatusCreated {
		return refusal(what, status, raw)
	}
	var created createdAgent
	if err := json.Unmarshal(raw, &created); err != nil {
		return fmt.Errorf("%s body is not the expected JSON: %w", what, err)
	}
	switch {
	case created.ID == "":
		return fmt.Errorf("%s returned no id", what)
	case created.Domain == "":
		return fmt.Errorf("%s returned no domain", what)
	case created.Status != statusVerification:
		return fmt.Errorf("%s returned status %q, want %q: a new agent has a challenge to answer", what, created.Status, statusVerification)
	case created.StatusURL == "":
		return fmt.Errorf("%s returned no status_url", what)
	}
	normalized, err := dnsid.NormalizeFQDN(created.Domain)
	if err != nil {
		return fmt.Errorf("%s returned domain %q, which is not a valid name: %w", what, created.Domain, err)
	}
	if normalized != created.Domain {
		return fmt.Errorf("%s returned domain %q, want its normalized form %q", what, created.Domain, normalized)
	}
	a.id, a.domain = created.ID, created.Domain
	return nil
}

// agentStatus is the scenario's own view of the status answer: the fields
// it checks, out of the many the reference API reports.
type agentStatus struct {
	ID             string `json:"id"`
	Domain         string `json:"domain"`
	Status         string `json:"status"`
	ProtocolStatus *struct {
		State string `json:"state"`
	} `json:"protocolStatus"`
	Challenge          string     `json:"challenge"`
	ChallengeExpiresAt *time.Time `json:"challenge_expires_at"`
}

// statusPath is the reference API's status route for an agent.
func statusPath(fqdn string) string {
	return "/api/v1/agent/" + url.PathEscape(fqdn) + "/status"
}

// statusProvisioning reads the agent's status after registration: the
// registry still calls it what it did, reports VERIFICATION with the
// specification's PROVISIONING under protocolStatus, and hands out the
// challenge to sign with its expiry. The step does not judge whether the
// expiry is still ahead, since the runner's clock is not the target's;
// answering the challenge in step 2.4 settles that. It keeps the
// challenge for the agent to answer.
func (a *agent) statusProvisioning(ctx context.Context, t *conformance.Target) error {
	what := "GET " + statusPath(a.domain)
	status, raw, err := t.Get(ctx, statusPath(a.domain))
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return refusal(what, status, raw)
	}
	var got agentStatus
	if err := json.Unmarshal(raw, &got); err != nil {
		return fmt.Errorf("%s body is not the expected JSON: %w", what, err)
	}
	switch {
	case got.ID != a.id:
		return fmt.Errorf("%s returned id %q, want %q as registered", what, got.ID, a.id)
	case got.Domain != a.domain:
		return fmt.Errorf("%s returned domain %q, want %q as registered", what, got.Domain, a.domain)
	case got.Status != statusVerification:
		return fmt.Errorf("%s returned status %q, want %q: the challenge is unanswered", what, got.Status, statusVerification)
	case got.ProtocolStatus == nil:
		return fmt.Errorf("%s returned no protocolStatus", what)
	case got.ProtocolStatus.State != stateProvisioning:
		return fmt.Errorf("%s returned protocolStatus.state %q, want %q", what, got.ProtocolStatus.State, stateProvisioning)
	case got.Challenge == "":
		return fmt.Errorf("%s returned no challenge: an agent in %s has one to answer", what, stateProvisioning)
	case got.ChallengeExpiresAt == nil || got.ChallengeExpiresAt.IsZero():
		return fmt.Errorf("%s returned no challenge_expires_at", what)
	}
	a.challenge = got.Challenge
	return nil
}

// statusUnknown asks for an agent no registry holds and expects 404 in the
// reference API's error shape with the not_found code.
func statusUnknown(ctx context.Context, t *conformance.Target) error {
	what := "GET " + statusPath(unknownAgent)
	status, raw, err := t.Get(ctx, statusPath(unknownAgent))
	if err != nil {
		return err
	}
	if status != http.StatusNotFound {
		return fmt.Errorf("%s returned HTTP %d, want 404 for an agent the registry does not hold", what, status)
	}
	apiErr := &apiError{Status: status}
	if err := json.Unmarshal(raw, apiErr); err != nil {
		return fmt.Errorf("%s body is not the expected JSON: %w", what, err)
	}
	if apiErr.Code != codeNotFound {
		return fmt.Errorf("%s returned error code %q, want %q", what, apiErr.Code, codeNotFound)
	}
	return nil
}

// agentRegister registers a managed agent the way dnsid-go does and reads
// it back. The registry assigns a name under its zone and answers 201 with
// the id, the domain and the VERIFICATION status; the status route then
// shows the agent in PROVISIONING with a challenge to answer, and 404 for
// an agent it does not hold.
func agentRegister() *conformance.Scenario {
	a := newAgent()
	return &conformance.Scenario{
		ID:    "agent-register",
		Suite: conformance.SuiteCore,
		Tags:  []string{conformance.TagRequired},
		Steps: []conformance.Step{
			{
				Name: "register",
				Run:  a.register,
			},
			{
				Name: "status-provisioning",
				Run:  a.statusProvisioning,
			},
			{
				Name: "status-unknown",
				Run:  statusUnknown,
			},
		},
	}
}
