package scenarios

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"

	dnsid "github.com/dnsid-ai/dnsid-go"

	"github.com/dnsid-ai/server/conformance"
)

// Status names once the challenge is answered: READY is the reference
// API's name for the registry's ACTIVE, which protocolStatus carries.
const (
	statusReady = "READY"
	stateActive = "ACTIVE"
)

// The registry's stable codes for a refused answer, the hosted registry's
// names. A wrong nonce is the caller's to fix by reading the status route
// again; a signature the operational key did not make is a failed proof;
// an agent past PROVISIONING, VERIFICATION in the status route's names,
// has no challenge to answer.
const (
	codeChallengeNotFound           = "challenge_not_found"
	codeSignatureVerificationFailed = "signature_verification_failed"
	codeAgentNotInVerification      = "agent_not_in_verification"
)

// challengePath is the reference API's challenge route for an agent.
func challengePath(fqdn string) string {
	return "/api/v1/agent/" + url.PathEscape(fqdn) + "/challenge"
}

// sign returns the signature over the nonce bytes by keys, encoded as the
// challenge route takes it: base64url without padding.
func signWith(keys *dnsid.LocalKeyProvider, nonce string) (string, error) {
	sig, err := keys.Sign([]byte(nonce))
	if err != nil {
		return "", fmt.Errorf("signing the challenge: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(sig.Signature), nil
}

// sign signs the nonce with the agent's own operational key.
func (a *agent) sign(nonce string) (string, error) {
	return signWith(a.keys, nonce)
}

// answer posts body to the agent's challenge route and returns the
// status and the raw body.
func (a *agent) answer(ctx context.Context, t *conformance.Target, body map[string]any) (int, []byte, error) {
	return t.Post(ctx, challengePath(a.domain), body)
}

// expectRefusal checks a refused request: the status is wantStatus, the
// body is the reference API's error shape, and the code is wantCode when
// one is given.
func expectRefusal(what string, status int, raw []byte, wantStatus int, wantCode string) error {
	if status != wantStatus {
		return fmt.Errorf("%s returned HTTP %d, want %d", what, status, wantStatus)
	}
	apiErr := &apiError{Status: status}
	if err := json.Unmarshal(raw, apiErr); err != nil {
		return fmt.Errorf("%s body is not the expected JSON: %w", what, err)
	}
	if apiErr.Code == "" {
		return fmt.Errorf("%s returned no error code", what)
	}
	if wantCode != "" && apiErr.Code != wantCode {
		return fmt.Errorf("%s returned error code %q, want %q", what, apiErr.Code, wantCode)
	}
	return nil
}

// registerAndReadChallenge is the setup: register the agent and read the
// challenge from the status route, the two steps of agent-register.
func (a *agent) registerAndReadChallenge(ctx context.Context, t *conformance.Target) error {
	if err := a.register(ctx, t); err != nil {
		return err
	}
	return a.statusProvisioning(ctx, t)
}

// otherNonce draws a nonce the registry never issued, in the shape of
// one it does.
func otherNonce() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("drawing a nonce: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// answerWrongNonce signs a nonce the registry never issued, so the
// signature is right and only the nonce is wrong: the registry refuses
// with challenge_not_found.
func (a *agent) answerWrongNonce(ctx context.Context, t *conformance.Target) error {
	nonce, err := otherNonce()
	if err != nil {
		return err
	}
	signature, err := a.sign(nonce)
	if err != nil {
		return err
	}
	what := "POST " + challengePath(a.domain) + " with a nonce the registry did not issue"
	status, raw, err := a.answer(ctx, t, map[string]any{"nonce": nonce, "signature": signature})
	if err != nil {
		return err
	}
	return expectRefusal(what, status, raw, http.StatusBadRequest, codeChallengeNotFound)
}

// answerWithoutNonce sends a signature and no nonce. The contract makes
// the nonce required, so the answer is 400 whatever the registry's reason.
func (a *agent) answerWithoutNonce(ctx context.Context, t *conformance.Target) error {
	signature, err := a.sign(a.challenge)
	if err != nil {
		return err
	}
	what := "POST " + challengePath(a.domain) + " without a nonce"
	status, raw, err := a.answer(ctx, t, map[string]any{"signature": signature})
	if err != nil {
		return err
	}
	return expectRefusal(what, status, raw, http.StatusBadRequest, "")
}

// answerWrongKey sends the right nonce signed by a key that is not the
// agent's operational key: the proof fails and the registry refuses with
// signature_verification_failed.
func (a *agent) answerWrongKey(ctx context.Context, t *conformance.Target) error {
	signature, err := signWith(dnsid.GenerateEd25519KeyProvider(), a.challenge)
	if err != nil {
		return err
	}
	what := "POST " + challengePath(a.domain) + " signed by another key"
	status, raw, err := a.answer(ctx, t, map[string]any{"nonce": a.challenge, "signature": signature})
	if err != nil {
		return err
	}
	return expectRefusal(what, status, raw, http.StatusBadRequest, codeSignatureVerificationFailed)
}

// stillProvisioning reads the status after the refusals: the agent is
// still PROVISIONING and the challenge is the one issued, so a refused
// answer changed nothing.
func (a *agent) stillProvisioning(ctx context.Context, t *conformance.Target) error {
	issued := a.challenge
	if err := a.statusProvisioning(ctx, t); err != nil {
		return fmt.Errorf("after the refused answers: %w", err)
	}
	if a.challenge != issued {
		return fmt.Errorf("GET %s returned challenge %q after the refused answers, want the issued %q: a refused answer must not change the challenge", statusPath(a.domain), a.challenge, issued)
	}
	return nil
}

// answerChallenge sends the right answer: the issued nonce signed by the
// operational key. The registry accepts it with 202 and nothing else. The
// signature is kept for the replay.
func (a *agent) answerChallenge(ctx context.Context, t *conformance.Target) error {
	signature, err := a.sign(a.challenge)
	if err != nil {
		return err
	}
	what := "POST " + challengePath(a.domain) + " with the right answer"
	status, raw, err := a.answer(ctx, t, map[string]any{"nonce": a.challenge, "signature": signature})
	if err != nil {
		return err
	}
	if status != http.StatusAccepted {
		return refusal(what, status, raw)
	}
	a.signature = signature
	return nil
}

// statusActive reads the status after the answer: READY, with the
// specification's ACTIVE under protocolStatus, and no challenge left to
// answer.
func (a *agent) statusActive(ctx context.Context, t *conformance.Target) error {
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
	case got.Status != statusReady:
		return fmt.Errorf("%s returned status %q after the challenge was answered, want %q", what, got.Status, statusReady)
	case got.ProtocolStatus == nil:
		return fmt.Errorf("%s returned no protocolStatus", what)
	case got.ProtocolStatus.State != stateActive:
		return fmt.Errorf("%s returned protocolStatus.state %q, want %q", what, got.ProtocolStatus.State, stateActive)
	case got.Challenge != "":
		return fmt.Errorf("%s still reports a challenge after it was answered", what)
	case got.ChallengeExpiresAt != nil:
		return fmt.Errorf("%s still reports challenge_expires_at after the challenge was answered", what)
	}
	return nil
}

// replay sends the accepted answer again. The route is idempotent: the
// same answer gets the same 202, so a client that lost the first can
// retry, and the agent is ACTIVE either way.
func (a *agent) replay(ctx context.Context, t *conformance.Target) error {
	what := "POST " + challengePath(a.domain) + " replaying the accepted answer"
	status, raw, err := a.answer(ctx, t, map[string]any{"nonce": a.challenge, "signature": a.signature})
	if err != nil {
		return err
	}
	if status != http.StatusAccepted {
		return refusal(what, status, raw)
	}
	return nil
}

// answerAfterActive sends a different answer once the agent is ACTIVE: a
// nonce the registry never issued, correctly signed. Only the accepted
// answer is replayable; anything else is refused with 409, since the
// agent is no longer in VERIFICATION.
func (a *agent) answerAfterActive(ctx context.Context, t *conformance.Target) error {
	nonce, err := otherNonce()
	if err != nil {
		return err
	}
	signature, err := a.sign(nonce)
	if err != nil {
		return err
	}
	what := "POST " + challengePath(a.domain) + " with another answer after activation"
	status, raw, err := a.answer(ctx, t, map[string]any{"nonce": nonce, "signature": signature})
	if err != nil {
		return err
	}
	return expectRefusal(what, status, raw, http.StatusConflict, codeAgentNotInVerification)
}

// challengeUnknown answers for an agent the registry does not hold, with
// a well-formed signature so the step tests the lookup alone: a registry
// may check the signature's shape before or after it looks the agent up.
func (a *agent) challengeUnknown(ctx context.Context, t *conformance.Target) error {
	signature, err := a.sign("nonce")
	if err != nil {
		return err
	}
	what := "POST " + challengePath(unknownAgent)
	status, raw, err := t.Post(ctx, challengePath(unknownAgent), map[string]any{"nonce": "nonce", "signature": signature})
	if err != nil {
		return err
	}
	return expectRefusal(what, status, raw, http.StatusNotFound, codeNotFound)
}

// agentChallenge proves possession of the operational key the way dnsid-go
// does: register, read the nonce from the status route, sign it, send it,
// and see the agent become READY. Before the right answer come the
// answers a registry must refuse without moving the agent: a nonce it
// did not issue, no nonce, and a signature by another key. After it come
// a replay of the accepted answer, accepted again since the route is
// idempotent, another answer, refused because the agent is no longer in
// VERIFICATION, and an answer for an agent that does not exist.
func agentChallenge() *conformance.Scenario {
	a := newAgent()
	return &conformance.Scenario{
		ID:    "agent-challenge",
		Suite: conformance.SuiteCore,
		Tags:  []string{conformance.TagRequired},
		Steps: []conformance.Step{
			{Name: "register", Run: a.registerAndReadChallenge},
			{Name: "answer-wrong-nonce", Run: a.answerWrongNonce},
			{Name: "answer-without-nonce", Run: a.answerWithoutNonce},
			{Name: "answer-wrong-key", Run: a.answerWrongKey},
			{Name: "still-provisioning", Run: a.stillProvisioning},
			{Name: "answer", Run: a.answerChallenge},
			{Name: "status-active", Run: a.statusActive},
			{Name: "replay", Run: a.replay},
			{Name: "answer-after-active", Run: a.answerAfterActive},
			{Name: "challenge-unknown", Run: a.challengeUnknown},
		},
	}
}
