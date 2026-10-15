package scenarios

import (
	"context"
	"encoding/json"
	"fmt"
	"mime"
	"net/http"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"

	"github.com/dnsid-ai/server/conformance"
)

// eventRevocation is the draft's name for the event a registry records
// when it revokes an agent.
const eventRevocation = "REVOCATION"

// agentLifecycle ends agents the way dnsid-go's RevokeAgent and
// CancelAgent do and checks what a relying party then sees. An ACTIVE
// agent is issued an OIDC token for its assertion. Revoked at the owner's
// request, it is REVOKED with the draft's cessationOfOperation reason in
// its status document. Its operational key URL answers the 410 tombstone,
// the token endpoint refuses it naming the state, and a second revocation
// is refused. The history records a REVOCATION and the transparency log
// holds the registry's REVOCATION entry after the ISSUANCE. A registration
// that has not completed can be cancelled, which is the same revocation
// and leaves the challenge unanswerable. An ACTIVE agent cannot be
// cancelled, a reason the SDK does not send is refused, and key_compromise
// maps onto keyCompromise.
func agentLifecycle() *conformance.Scenario {
	var revoked, cancelled, compromised *agent
	var issuer *oidcDiscoveryDocument
	return &conformance.Scenario{
		ID:    "agent-lifecycle",
		Suite: conformance.SuiteCore,
		Tags:  []string{conformance.TagRequired, "security"},
		Steps: []conformance.Step{
			{
				Name: "register",
				Run: func(ctx context.Context, t *conformance.Target) error {
					var err error
					if revoked, err = newAgent(); err != nil {
						return err
					}
					return revoked.register(ctx, t)
				},
			},
			{
				Name: "answer-challenge",
				Run: func(ctx context.Context, t *conformance.Target) error {
					if err := revoked.answerChallenge(ctx, t); err != nil {
						return err
					}
					return revoked.expectReady(ctx, t)
				},
			},
			{
				Name: "log-issuance",
				Run: func(ctx context.Context, t *conformance.Target) error {
					_, _, err := revoked.logIssuance(ctx, t)
					return err
				},
			},
			{
				Name: "oidc-token",
				Run: func(ctx context.Context, t *conformance.Target) error {
					var err error
					if issuer, err = discoverOIDC(ctx, t); err != nil {
						return err
					}
					var set oidcJWKS
					if err := getJSON(ctx, t, issuer.JWKSURI, &set); err != nil {
						return err
					}
					tok, err := revoked.mintToken(ctx, t, issuer)
					if err != nil {
						return fmt.Errorf("POST %s for an ACTIVE agent: %w", issuer.TokenEndpoint, err)
					}
					return checkIssuedToken(tok.AccessToken, set, issuer.Issuer, revoked.domain)
				},
			},
			{
				Name: "revoke",
				Run: func(ctx context.Context, t *conformance.Target) error {
					res, err := revoked.revoke(ctx, t, revokeReasonOwnerRequest)
					if err != nil {
						return err
					}
					if res.Status != stateRevoked {
						return fmt.Errorf("POST %s: status = %q, want %s", revoked.path("/revoke"), res.Status, stateRevoked)
					}
					return nil
				},
			},
			{
				Name: "wait-revoked",
				Run: func(ctx context.Context, t *conformance.Target) error {
					return revoked.waitRevoked(ctx, t, reasonCessationOfOperation)
				},
			},
			{
				Name: "oidc-token-refused",
				Run: func(ctx context.Context, t *conformance.Target) error {
					_, err := revoked.mintToken(ctx, t, issuer)
					return expectTokenError(err, "POST "+issuer.TokenEndpoint+" for a revoked agent", codeInvalidGrant, stateRevoked)
				},
			},
			{
				Name: "jwks-tombstone",
				Run: func(ctx context.Context, t *conformance.Target) error {
					ku, err := revoked.kuURL(ctx, t)
					if err != nil {
						return err
					}
					resp, err := t.GetHosted(ctx, ku.Host, ku.RequestURI())
					if err != nil {
						return err
					}
					if resp.Status != http.StatusGone {
						return fmt.Errorf("GET %s on host %s returned %d, want 410 for a revoked agent's key", ku.RequestURI(), ku.Host, resp.Status)
					}
					if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || mt != "application/json" {
						return fmt.Errorf("GET %s on host %s: Content-Type = %q, want application/json", ku.RequestURI(), ku.Host, resp.Header.Get("Content-Type"))
					}
					var tombstone struct {
						Status string `json:"status"`
						Keys   []any  `json:"keys"`
					}
					if err := json.Unmarshal(resp.Body, &tombstone); err != nil {
						return fmt.Errorf("GET %s on host %s: body is not JSON: %w", ku.RequestURI(), ku.Host, err)
					}
					if tombstone.Status != tombstoneStatusRevoked {
						return fmt.Errorf("GET %s on host %s: status = %q, want %q", ku.RequestURI(), ku.Host, tombstone.Status, tombstoneStatusRevoked)
					}
					if len(tombstone.Keys) != 0 {
						return fmt.Errorf("GET %s on host %s: a revoked agent's tombstone still serves %d keys", ku.RequestURI(), ku.Host, len(tombstone.Keys))
					}
					return nil
				},
			},
			{
				Name: "revoke-again",
				Run: func(ctx context.Context, t *conformance.Target) error {
					_, err := revoked.revoke(ctx, t, revokeReasonOwnerRequest)
					if err := expectAPIError(err, "POST "+revoked.path("/revoke")+" on a revoked agent", http.StatusConflict, ""); err != nil {
						return err
					}
					return revoked.expectRevoked(ctx, t, reasonCessationOfOperation)
				},
			},
			{
				Name: "events-revocation",
				Run: func(ctx context.Context, t *conformance.Target) error {
					page, err := revoked.events(ctx, t, 1, "")
					if err != nil {
						return err
					}
					if len(page.Events) != 1 || page.Events[0].EventType != eventRevocation {
						return fmt.Errorf("GET %s: newest event = %+v, want %s", revoked.path("/events"), page.Events, eventRevocation)
					}
					return nil
				},
			},
			{
				Name: "log-revocation-entry",
				Run: func(ctx context.Context, t *conformance.Target) error {
					return revoked.expectEnded(ctx, t, 2, dnsidlog.LogEventRevocation, reasonCessationOfOperation)
				},
			},
			{
				Name: "cancel",
				Run: func(ctx context.Context, t *conformance.Target) error {
					var err error
					if cancelled, err = newAgent(); err != nil {
						return err
					}
					if err := cancelled.register(ctx, t); err != nil {
						return err
					}
					res, err := cancelled.cancel(ctx, t)
					if err != nil {
						return err
					}
					if res.Status != stateRevoked {
						return fmt.Errorf("POST %s: status = %q, want %s: a cancelled registration is a revocation", cancelled.path("/cancel"), res.Status, stateRevoked)
					}
					return cancelled.waitRevoked(ctx, t, reasonCessationOfOperation)
				},
			},
			{
				Name: "cancelled-challenge-refused",
				Run: func(ctx context.Context, t *conformance.Target) error {
					signature, err := cancelled.sign("anything")
					if err != nil {
						return err
					}
					_, err = cancelled.submitChallenge(ctx, t, "anything", signature)
					if err := expectAPIError(err, "POST "+cancelled.challengePath()+" after cancellation", http.StatusConflict, ""); err != nil {
						return err
					}
					return cancelled.expectRevoked(ctx, t, reasonCessationOfOperation)
				},
			},
			{
				Name: "cancel-active-refused",
				Run: func(ctx context.Context, t *conformance.Target) error {
					var err error
					if compromised, err = newAgent(); err != nil {
						return err
					}
					if err := compromised.register(ctx, t); err != nil {
						return err
					}
					if err := compromised.answerChallenge(ctx, t); err != nil {
						return err
					}
					_, err = compromised.cancel(ctx, t)
					if err := expectAPIError(err, "POST "+compromised.path("/cancel")+" on an active agent", http.StatusConflict, ""); err != nil {
						return err
					}
					return compromised.expectReady(ctx, t)
				},
			},
			{
				Name: "unknown-reason-refused",
				Run: func(ctx context.Context, t *conformance.Target) error {
					_, err := compromised.revoke(ctx, t, "because")
					if err := expectAPIError(err, "POST "+compromised.path("/revoke")+" with a reason the SDK never sends", http.StatusBadRequest, ""); err != nil {
						return err
					}
					return compromised.expectReady(ctx, t)
				},
			},
			{
				Name: "revoke-key-compromise",
				Run: func(ctx context.Context, t *conformance.Target) error {
					if _, err := compromised.revoke(ctx, t, revokeReasonKeyCompromise); err != nil {
						return err
					}
					return compromised.waitRevoked(ctx, t, reasonKeyCompromise)
				},
			},
			{
				Name: "unknown-agent",
				Run: func(ctx context.Context, t *conformance.Target) error {
					for _, suffix := range []string{"/revoke", "/cancel"} {
						path := unknownAgentPath(suffix)
						var body any
						if suffix == "/revoke" {
							body = map[string]string{"reason": revokeReasonOwnerRequest}
						}
						_, err := requestJSON(ctx, t, http.MethodPost, path, body, nil)
						if err := expectAPIError(err, "POST "+path, http.StatusNotFound, ""); err != nil {
							return err
						}
					}
					return nil
				},
			},
		},
	}
}
