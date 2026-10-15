package scenarios

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"

	"github.com/dnsid-ai/server/conformance"
)

// CodeSelfManagedDisabled is the registry's stable code for a registration
// it refuses because self-managed agents are off. A scenario that needs
// them reports PRECONDITION with this code rather than FAIL, as
// conformance.md says of a target that does not offer a surface.
const CodeSelfManagedDisabled = "self_managed_disabled"

// Workflow status names the reference API uses, as dnsid-go names them.
const (
	statusReady        = "READY"
	statusVerification = "VERIFICATION"
)

// apiError is the one error shape of the reference API: a stable code
// under "error" and a message.
type apiError struct {
	Status  int
	Code    string `json:"error"`
	Message string `json:"message"`
}

func (e *apiError) Error() string {
	if e.Code == "" {
		return fmt.Sprintf("HTTP %d with no error code", e.Status)
	}
	return fmt.Sprintf("HTTP %d %s: %s", e.Status, e.Code, e.Message)
}

// requestJSON sends one API request under the base URL with an optional
// JSON body. A 2xx answer is decoded into out, when out is non-nil, and
// the status is returned. Any other answer is returned as an *apiError
// carrying the status and whatever code and message the body had, except
// self_managed_disabled, which becomes a PreconditionError.
func requestJSON(ctx context.Context, t *conformance.Target, method, path string, body, out any) (int, error) {
	if t.BaseURL == "" {
		return 0, conformance.Preconditionf(conformance.CodeMissingBaseURL, "the scenario needs --base-url")
	}
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return 0, fmt.Errorf("encoding %s %s body: %w", method, path, err)
		}
		reader = bytes.NewReader(data)
	}
	u := strings.TrimRight(t.BaseURL, "/") + "/" + strings.TrimLeft(path, "/")
	req, err := http.NewRequestWithContext(ctx, method, u, reader)
	if err != nil {
		return 0, fmt.Errorf("building %s %s: %w", method, path, err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := t.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, fmt.Errorf("reading %s %s body: %w", method, path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		apiErr := &apiError{Status: resp.StatusCode}
		_ = json.Unmarshal(raw, apiErr)
		if apiErr.Code == CodeSelfManagedDisabled {
			return resp.StatusCode, conformance.Preconditionf(CodeSelfManagedDisabled, "%s %s: %s", method, path, apiErr.Message)
		}
		return resp.StatusCode, apiErr
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, fmt.Errorf("%s %s body is not the expected JSON: %w", method, path, err)
		}
	}
	return resp.StatusCode, nil
}

// expectAPIError asserts that err is the registry refusing with the given
// status and, when wantCode is not empty, the given code.
func expectAPIError(err error, what string, wantStatus int, wantCode string) error {
	if err == nil {
		return fmt.Errorf("%s was accepted, want HTTP %d %s", what, wantStatus, wantCode)
	}
	var apiErr *apiError
	if !errors.As(err, &apiErr) {
		return err
	}
	if apiErr.Status != wantStatus {
		return fmt.Errorf("%s returned %w, want HTTP %d", what, apiErr, wantStatus)
	}
	if apiErr.Code == "" {
		return fmt.Errorf("%s returned HTTP %d with no error code in the body", what, apiErr.Status)
	}
	if wantCode != "" && apiErr.Code != wantCode {
		return fmt.Errorf("%s returned %w, want code %s", what, apiErr, wantCode)
	}
	return nil
}

// agentDetail is the scenarios' view of the status document.
type agentDetail struct {
	ID                 string    `json:"id"`
	Domain             string    `json:"domain"`
	Status             string    `json:"status"`
	Managed            string    `json:"managed"`
	Challenge          string    `json:"challenge"`
	ChallengeExpiresAt time.Time `json:"challenge_expires_at"`
	DNSPublished       bool      `json:"dns_published"`
	ProtocolStatus     struct {
		State            string    `json:"state"`
		LastTransitionAt time.Time `json:"lastTransitionAt"`
		RevocationReason string    `json:"revocationReason"`
	} `json:"protocolStatus"`
	RevocationReason  string    `json:"revocation_reason"`
	RevokedAt         time.Time `json:"revoked_at"`
	PublicationConfig struct {
		GovernanceID string `json:"governance_id"`
		KuURL        string `json:"ku_url"`
		EkURL        string `json:"ek_url"`
		LogRef       string `json:"log_ref"`
		StatusURL    string `json:"status_url"`
	} `json:"publication_config"`
}

// agentEvent is the scenarios' view of one audit event.
type agentEvent struct {
	ID        string         `json:"id"`
	AgentID   string         `json:"agent_id"`
	EventType string         `json:"event_type"`
	CreatedAt time.Time      `json:"created_at"`
	ActorID   string         `json:"actor_id"`
	Details   map[string]any `json:"details"`
}

// eventPage is one page of an agent's events.
type eventPage struct {
	Events     []agentEvent `json:"events"`
	NextCursor string       `json:"next_cursor"`
}

// agentListItem is the scenarios' view of one agent in a listing.
type agentListItem struct {
	ID            string    `json:"id"`
	Domain        string    `json:"domain"`
	DomainDisplay string    `json:"domain_display"`
	Environment   string    `json:"environment"`
	Status        string    `json:"status"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// agentPage is one page of a listing.
type agentPage struct {
	Agents     []agentListItem `json:"agents"`
	NextCursor string          `json:"next_cursor"`
}

// lifecycleResult is the scenarios' view of the answer to revoke, cancel
// and retire.
type lifecycleResult struct {
	ID         string `json:"id"`
	Status     string `json:"status"`
	StatusNote string `json:"status_note"`
}

// Specification states and REVOCATION reason codes as the status document
// carries them, and the SDK's revoke reasons as dnsid-go names them.
const (
	stateRevoked                = "REVOKED"
	stateRetired                = "RETIRED"
	reasonCessationOfOperation  = "cessationOfOperation"
	reasonKeyCompromise         = "keyCompromise"
	revokeReasonOwnerRequest    = string(dnsid.RegistryRevocationReasonOwnerRequest)
	revokeReasonKeyCompromise   = string(dnsid.RegistryRevocationReasonKeyCompromise)
	tombstoneStatusRevoked      = "revoked"
	lifecycleStatusCancelledBad = "CANCELLED"
)

// Who hosts an agent's documents, as the status document's managed field
// says it: the registry, or the agent itself.
const (
	managedByRegistry = "dnsid"
	managedBySelf     = "self"
)

// agent is the runner playing one agent: the name it asked for, what the
// registry called it, who hosts its documents, and the operational key it
// holds through dnsid-go.
type agent struct {
	name    string
	id      string
	domain  string
	managed string
	keys    *dnsid.LocalKeyProvider
}

// newAgent generates an operational key and a name no earlier run used, so
// the scenario passes against a registry that remembers. The name is a
// label for the registry to put under its zone.
func newAgent() (*agent, error) {
	label, err := freshLabel()
	if err != nil {
		return nil, err
	}
	return &agent{name: label, managed: managedByRegistry, keys: dnsid.GenerateEd25519KeyProvider()}, nil
}

// newSelfManagedAgent is newAgent for an agent on a name of its own below
// domain, which it will host its operational key on.
func newSelfManagedAgent(domain string) (*agent, error) {
	label, err := freshLabel()
	if err != nil {
		return nil, err
	}
	return &agent{name: label + "." + domain, managed: managedBySelf, keys: dnsid.GenerateEd25519KeyProvider()}, nil
}

// freshLabel is a label no earlier run used.
func freshLabel() (string, error) {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("choosing an agent name: %w", err)
	}
	return "conformance-" + hex.EncodeToString(b[:]), nil
}

// publicJWK is the agent's operational public key as the request carries
// it.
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

// register creates the agent at the registry and records the name it was
// given. It is the first step of every scenario that needs an agent. A
// managed agent asks for its label under the registry's zone, the way
// dnsid-go does; a self-managed one gives its own domain and no managed
// field, which is also what dnsid-go sends, and must get exactly that
// name back.
func (a *agent) register(ctx context.Context, t *conformance.Target) error {
	key, err := a.publicJWK()
	if err != nil {
		return err
	}
	body := map[string]any{"public_key": key, "environment": "production"}
	if a.managed == managedBySelf {
		body["domain"] = a.name
	} else {
		body["name"], body["managed"] = a.name, true
	}
	var created struct {
		ID            string `json:"id"`
		Domain        string `json:"domain"`
		DomainDisplay string `json:"domain_display"`
		Name          string `json:"name"`
		Status        string `json:"status"`
		StatusURL     string `json:"status_url"`
	}
	status, err := requestJSON(ctx, t, http.MethodPost, "/api/v1/agent", body, &created)
	if err != nil {
		return fmt.Errorf("POST /api/v1/agent: %w", err)
	}
	if status != http.StatusCreated {
		return fmt.Errorf("POST /api/v1/agent returned %d, want 201", status)
	}
	switch {
	case created.ID == "":
		return fmt.Errorf("POST /api/v1/agent returned no id")
	case created.Domain == "":
		return fmt.Errorf("POST /api/v1/agent returned no domain")
	case a.managed == managedBySelf && !strings.EqualFold(created.Domain, a.name):
		return fmt.Errorf("POST /api/v1/agent assigned %q, want the agent's own domain %q", created.Domain, a.name)
	case a.managed != managedBySelf && !strings.HasPrefix(created.Domain, a.name+"."):
		return fmt.Errorf("POST /api/v1/agent assigned %q, want the requested name %q under the registry's zone", created.Domain, a.name)
	case created.Status != statusVerification:
		return fmt.Errorf("POST /api/v1/agent returned status %q, want %q: a new agent has a challenge to answer", created.Status, statusVerification)
	case created.StatusURL == "":
		return fmt.Errorf("POST /api/v1/agent returned no status_url")
	}
	a.id, a.domain = created.ID, created.Domain
	return nil
}

// statusPath is the agent's status route.
func (a *agent) statusPath() string {
	return "/api/v1/agent/" + url.PathEscape(a.domain) + "/status"
}

// status reads the agent's detail and checks the fields every state has.
func (a *agent) status(ctx context.Context, t *conformance.Target) (*agentDetail, error) {
	var detail agentDetail
	if _, err := requestJSON(ctx, t, http.MethodGet, a.statusPath(), nil, &detail); err != nil {
		return nil, fmt.Errorf("GET %s: %w", a.statusPath(), err)
	}
	switch {
	case detail.ID != a.id:
		return nil, fmt.Errorf("GET %s: id = %q, want %q from registration", a.statusPath(), detail.ID, a.id)
	case detail.Domain != a.domain:
		return nil, fmt.Errorf("GET %s: domain = %q, want %q from registration", a.statusPath(), detail.Domain, a.domain)
	case detail.Managed != a.managed:
		return nil, fmt.Errorf("GET %s: managed = %q, want %q", a.statusPath(), detail.Managed, a.managed)
	case detail.ProtocolStatus.LastTransitionAt.IsZero():
		return nil, fmt.Errorf("GET %s: protocolStatus.lastTransitionAt is missing", a.statusPath())
	}
	return &detail, nil
}

// expectProvisioning reads the agent's detail and checks it is awaiting
// its challenge: VERIFICATION, PROVISIONING, and a nonce that has not
// expired.
func (a *agent) expectProvisioning(ctx context.Context, t *conformance.Target) (*agentDetail, error) {
	detail, err := a.status(ctx, t)
	if err != nil {
		return nil, err
	}
	switch {
	case detail.Status != statusVerification:
		return nil, fmt.Errorf("GET %s: status = %q, want %q while the challenge is unanswered", a.statusPath(), detail.Status, statusVerification)
	case detail.ProtocolStatus.State != "PROVISIONING":
		return nil, fmt.Errorf("GET %s: protocolStatus.state = %q, want PROVISIONING", a.statusPath(), detail.ProtocolStatus.State)
	case detail.Challenge == "":
		return nil, fmt.Errorf("GET %s: no challenge for an agent in PROVISIONING", a.statusPath())
	case detail.ChallengeExpiresAt.IsZero():
		return nil, fmt.Errorf("GET %s: challenge_expires_at is missing", a.statusPath())
	case !detail.ChallengeExpiresAt.After(time.Now()):
		return nil, fmt.Errorf("GET %s: challenge already expired at %s", a.statusPath(), detail.ChallengeExpiresAt.Format(time.RFC3339))
	}
	return detail, nil
}

// expectReady reads the agent's detail and checks the challenge has been
// accepted: READY, ACTIVE, and no challenge any more.
func (a *agent) expectReady(ctx context.Context, t *conformance.Target) error {
	detail, err := a.status(ctx, t)
	if err != nil {
		return err
	}
	switch {
	case detail.Status != statusReady:
		return fmt.Errorf("GET %s: status = %q, want %q after the challenge was accepted", a.statusPath(), detail.Status, statusReady)
	case detail.ProtocolStatus.State != "ACTIVE":
		return fmt.Errorf("GET %s: protocolStatus.state = %q, want ACTIVE", a.statusPath(), detail.ProtocolStatus.State)
	case detail.Challenge != "" || !detail.ChallengeExpiresAt.IsZero():
		return fmt.Errorf("GET %s: challenge still reported after it was accepted", a.statusPath())
	}
	return nil
}

// challengePath is the agent's challenge route.
func (a *agent) challengePath() string {
	return "/api/v1/agent/" + url.PathEscape(a.domain) + "/challenge"
}

// sign signs the nonce with the operational key and returns the signature
// as the challenge request carries it: unpadded base64url.
func (a *agent) sign(nonce string) (string, error) {
	sig, err := a.keys.Sign([]byte(nonce))
	if err != nil {
		return "", fmt.Errorf("signing the challenge: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(sig.Signature), nil
}

// submitChallenge posts an answer and returns the registry's verdict.
func (a *agent) submitChallenge(ctx context.Context, t *conformance.Target, nonce, signature string) (int, error) {
	return requestJSON(ctx, t, http.MethodPost, a.challengePath(), map[string]string{"nonce": nonce, "signature": signature}, nil)
}

// answerChallenge reads the outstanding nonce, signs it and submits the
// answer, the happy path of agent-challenge, for a scenario that needs an
// ACTIVE agent and is not itself about the challenge.
func (a *agent) answerChallenge(ctx context.Context, t *conformance.Target) error {
	detail, err := a.expectProvisioning(ctx, t)
	if err != nil {
		return err
	}
	signature, err := a.sign(detail.Challenge)
	if err != nil {
		return err
	}
	status, err := a.submitChallenge(ctx, t, detail.Challenge, signature)
	if err != nil {
		return fmt.Errorf("POST %s with the right answer: %w", a.challengePath(), err)
	}
	if status != http.StatusAccepted {
		return fmt.Errorf("POST %s returned %d, want 202", a.challengePath(), status)
	}
	return nil
}

// path is a route of the agent under /api/v1/agent/{fqdn}.
func (a *agent) path(suffix string) string {
	return "/api/v1/agent/" + url.PathEscape(a.domain) + suffix
}

// events reads one page of the agent's events. limit 0 and an empty
// cursor leave the parameter out.
func (a *agent) events(ctx context.Context, t *conformance.Target, limit int, cursor string) (*eventPage, error) {
	query := url.Values{}
	if limit != 0 {
		query.Set("limit", fmt.Sprint(limit))
	}
	if cursor != "" {
		query.Set("cursor", cursor)
	}
	path := a.path("/events")
	if encoded := query.Encode(); encoded != "" {
		path += "?" + encoded
	}
	var page eventPage
	if _, err := requestJSON(ctx, t, http.MethodGet, path, nil, &page); err != nil {
		return nil, fmt.Errorf("GET %s: %w", path, err)
	}
	for i, e := range page.Events {
		switch {
		case e.ID == "":
			return nil, fmt.Errorf("GET %s: event %d has no id", path, i)
		case e.AgentID != a.id:
			return nil, fmt.Errorf("GET %s: event %s has agent_id %q, want %q", path, e.ID, e.AgentID, a.id)
		case e.EventType == "":
			return nil, fmt.Errorf("GET %s: event %s has no event_type", path, e.ID)
		case e.CreatedAt.IsZero():
			return nil, fmt.Errorf("GET %s: event %s has no created_at", path, e.ID)
		case i > 0 && e.CreatedAt.After(page.Events[i-1].CreatedAt):
			return nil, fmt.Errorf("GET %s: event %s is newer than the one before it; events are newest first", path, e.ID)
		}
	}
	return &page, nil
}

// listAgents reads one page of the registry's agents. limit 0 and an
// empty cursor leave the parameter out. Every item is checked for the
// fields the SDK requires.
func listAgents(ctx context.Context, t *conformance.Target, limit int, cursor string) (*agentPage, error) {
	query := url.Values{}
	if limit != 0 {
		query.Set("limit", fmt.Sprint(limit))
	}
	if cursor != "" {
		query.Set("cursor", cursor)
	}
	path := "/api/v1/agent"
	if encoded := query.Encode(); encoded != "" {
		path += "?" + encoded
	}
	var page agentPage
	if _, err := requestJSON(ctx, t, http.MethodGet, path, nil, &page); err != nil {
		return nil, fmt.Errorf("GET %s: %w", path, err)
	}
	for i, item := range page.Agents {
		switch {
		case item.ID == "" || item.Domain == "" || item.DomainDisplay == "":
			return nil, fmt.Errorf("GET %s: agent %d lacks id, domain or domain_display: %+v", path, i, item)
		case item.Status == "" || item.Environment == "":
			return nil, fmt.Errorf("GET %s: agent %s lacks status or environment", path, item.Domain)
		case item.CreatedAt.IsZero() || item.UpdatedAt.IsZero():
			return nil, fmt.Errorf("GET %s: agent %s lacks created_at or updated_at", path, item.Domain)
		}
	}
	return &page, nil
}

// lifecycle posts one of the lifecycle routes and returns the registry's
// answer, checked to name the agent.
func (a *agent) lifecycle(ctx context.Context, t *conformance.Target, suffix string, body any) (*lifecycleResult, error) {
	var res lifecycleResult
	status, err := requestJSON(ctx, t, http.MethodPost, a.path(suffix), body, &res)
	if err != nil {
		return nil, fmt.Errorf("POST %s: %w", a.path(suffix), err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("POST %s returned %d, want 200", a.path(suffix), status)
	}
	if res.ID != a.id {
		return nil, fmt.Errorf("POST %s: id = %q, want %q", a.path(suffix), res.ID, a.id)
	}
	return &res, nil
}

// revoke asks the registry to revoke the agent with an SDK reason.
func (a *agent) revoke(ctx context.Context, t *conformance.Target, reason string) (*lifecycleResult, error) {
	return a.lifecycle(ctx, t, "/revoke", map[string]string{"agent_id": a.id, "reason": reason})
}

// cancel asks the registry to cancel the agent's registration.
func (a *agent) cancel(ctx context.Context, t *conformance.Target) (*lifecycleResult, error) {
	return a.lifecycle(ctx, t, "/cancel", nil)
}

// retire asks the registry to retire the agent.
func (a *agent) retire(ctx context.Context, t *conformance.Target) (*lifecycleResult, error) {
	return a.lifecycle(ctx, t, "/retire", map[string]string{"agent_id": a.id})
}

// expectRetired reads the agent's detail and checks it is RETIRED in both
// the SDK's status and the specification's protocolStatus, with no
// revocation reason and no challenge, and returns the detail.
func (a *agent) expectRetired(ctx context.Context, t *conformance.Target) (*agentDetail, error) {
	detail, err := a.status(ctx, t)
	if err != nil {
		return nil, err
	}
	switch {
	case detail.Status != stateRetired:
		return nil, fmt.Errorf("GET %s: status = %q, want %s", a.statusPath(), detail.Status, stateRetired)
	case detail.ProtocolStatus.State != stateRetired:
		return nil, fmt.Errorf("GET %s: protocolStatus.state = %q, want %s", a.statusPath(), detail.ProtocolStatus.State, stateRetired)
	case detail.ProtocolStatus.RevocationReason != "" || detail.RevocationReason != "":
		return nil, fmt.Errorf("GET %s: a retired agent carries a revocation reason %q", a.statusPath(), detail.ProtocolStatus.RevocationReason)
	case detail.Challenge != "" || !detail.ChallengeExpiresAt.IsZero():
		return nil, fmt.Errorf("GET %s: a retired agent still has a challenge to answer", a.statusPath())
	}
	return detail, nil
}

// expectRevoked reads the agent's detail and checks it is REVOKED with
// the given reason code, in both the SDK's status and the specification's
// protocolStatus, with no challenge left to answer.
func (a *agent) expectRevoked(ctx context.Context, t *conformance.Target, reason string) error {
	detail, err := a.status(ctx, t)
	if err != nil {
		return err
	}
	return a.checkRevoked(detail, reason)
}

// checkRevoked is expectRevoked's judgement of a detail already read.
func (a *agent) checkRevoked(detail *agentDetail, reason string) error {
	switch {
	case detail.Status != stateRevoked:
		return fmt.Errorf("GET %s: status = %q, want %s", a.statusPath(), detail.Status, stateRevoked)
	case detail.ProtocolStatus.State != stateRevoked:
		return fmt.Errorf("GET %s: protocolStatus.state = %q, want %s", a.statusPath(), detail.ProtocolStatus.State, stateRevoked)
	case detail.ProtocolStatus.RevocationReason != reason:
		return fmt.Errorf("GET %s: protocolStatus.revocationReason = %q, want %q", a.statusPath(), detail.ProtocolStatus.RevocationReason, reason)
	case detail.Challenge != "" || !detail.ChallengeExpiresAt.IsZero():
		return fmt.Errorf("GET %s: a revoked agent still has a challenge to answer", a.statusPath())
	}
	return nil
}

// waitRevoked polls the status while the agent is still on its way to a
// terminal state, for a registry that revokes asynchronously, and then
// judges what it reached as expectRevoked does. A registry that never
// gets there within the wait fails with the last detail seen.
func (a *agent) waitRevoked(ctx context.Context, t *conformance.Target, reason string) error {
	const wait, every = 10 * time.Second, 200 * time.Millisecond
	deadline := time.Now().Add(wait)
	for {
		detail, err := a.status(ctx, t)
		if err != nil {
			return err
		}
		state := detail.ProtocolStatus.State
		if state == stateRevoked || state == stateRetired || !time.Now().Before(deadline) {
			return a.checkRevoked(detail, reason)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(every):
		}
	}
}

// kuURL reads where the registry says the agent's operational key is
// served, checked the way agent-jwks checks it.
func (a *agent) kuURL(ctx context.Context, t *conformance.Target) (*url.URL, error) {
	detail, err := a.status(ctx, t)
	if err != nil {
		return nil, err
	}
	ku, err := parseKuURL(detail.PublicationConfig.KuURL, a.domain)
	if err != nil {
		return nil, fmt.Errorf("GET %s: publication_config.ku_url: %w", a.statusPath(), err)
	}
	return ku, nil
}

// unknownAgentPath is a route of an agent that does not exist.
func unknownAgentPath(suffix string) string {
	return "/api/v1/agent/" + url.PathEscape("nobody-"+hex.EncodeToString([]byte{0xde, 0xad})+".unknown.invalid") + suffix
}
