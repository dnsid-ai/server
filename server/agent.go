package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"golang.org/x/net/idna"

	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/server/generated"
)

// The stable error codes the agent routes answer with. A client keys on
// the code, not the message; conformance.md treats self_managed_disabled
// as a PRECONDITION signal.
const (
	codeSelfManagedDisabled = "self_managed_disabled"
	codeInvalidDomain       = "invalid_domain"
	codeDomainOutsideZone   = "domain_outside_zone"
	codeInvalidPublicKey    = "invalid_public_key"
	codeInvalidCapabilities = "invalid_capabilities_url"
	codeAgentExists         = "agent_exists"
	codeNotFound            = "not_found"
	// The challenge route's refusals, named as the hosted registry names
	// them so one client reads both.
	codeAgentNotInVerification      = "agent_not_in_verification"
	codeChallengeNotFound           = "challenge_not_found"
	codeChallengeExpired            = "challenge_expired"
	codeSignatureVerificationFailed = "signature_verification_failed"
)

// errNoRegistry is what the agent routes return from a server built with
// no Registry.
var errNoRegistry = errors.New("server: no registry configured")

// CreateAgent answers POST /api/v1/agent: it registers a managed agent
// under the managed zone and issues its challenge (ADR 0001). A
// self-managed registration is refused with self_managed_disabled until
// slice 13 lands the option. The body has passed the document's checks;
// what the document cannot say, that a managed agent needs a key and that
// a domain must sit under the zone, is checked here and in the registry.
func (s *server) CreateAgent(ctx context.Context, req generated.CreateAgentRequestObject) (generated.CreateAgentResponseObject, error) {
	if s.deps.Registry == nil {
		return nil, errNoRegistry
	}
	body := *req.Body
	if body.Managed != nil && !*body.Managed {
		return refuseCreate(http.StatusForbidden, codeSelfManagedDisabled,
			"this server registers managed agents only; send managed: true or leave it out"), nil
	}
	if body.PublicKey == nil {
		return refuseCreate(http.StatusBadRequest, codeInvalidPublicKey,
			"public_key is required for a managed agent: its operational public key as a JWK"), nil
	}
	raw, err := json.Marshal(body.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("encoding public_key: %w", err)
	}
	key, err := registry.ParseOperationalKey(raw)
	if err != nil {
		return refuseCreate(http.StatusBadRequest, codeInvalidPublicKey, err.Error()), nil
	}
	agent, err := s.deps.Registry.Create(ctx, registry.CreateRequest{
		Domain:          deref(body.Domain),
		Name:            deref(body.Name),
		CapabilitiesURL: deref(body.CapabilitiesUrl),
		OperationalKey:  key,
	})
	switch {
	case err == nil:
	case errors.Is(err, registry.ErrAgentExists):
		return refuseCreate(http.StatusConflict, codeAgentExists, "an agent with this name already exists"), nil
	case errors.Is(err, registry.ErrDomainOutsideZone):
		return refuseCreate(http.StatusBadRequest, codeDomainOutsideZone,
			fmt.Sprintf("domain must be under the managed zone %s", s.deps.Registry.Zone())), nil
	case errors.Is(err, registry.ErrInvalidDomain):
		return refuseCreate(http.StatusBadRequest, codeInvalidDomain, err.Error()), nil
	case errors.Is(err, registry.ErrInvalidCapabilitiesURL):
		return refuseCreate(http.StatusBadRequest, codeInvalidCapabilities, err.Error()), nil
	default:
		return nil, err
	}

	created := generated.CreateAgent201JSONResponse{
		Id:                agent.FQDN,
		Domain:            agent.FQDN,
		DomainDisplay:     displayName(agent.FQDN),
		Status:            registryStatus(agent.State),
		StatusUrl:         requestOrigin(ctx) + statusPath(agent.FQDN),
		PublicationConfig: s.publicationConfig(agent),
	}
	if agent.Name != "" {
		created.Name = &agent.Name
	}
	return created, nil
}

// GetAgentStatus answers GET /api/v1/agent/{fqdn}/status with the agent in
// the contract's AgentDetail shape. A name the registry does not hold, or
// that is not a name at all, is 404 not_found, since the route exists and
// the agent does not.
func (s *server) GetAgentStatus(ctx context.Context, req generated.GetAgentStatusRequestObject) (generated.GetAgentStatusResponseObject, error) {
	if s.deps.Registry == nil {
		return nil, errNoRegistry
	}
	agent, err := s.deps.Registry.Get(ctx, req.Fqdn)
	switch {
	case err == nil:
	case errors.Is(err, registry.ErrAgentNotFound), errors.Is(err, registry.ErrInvalidDomain):
		return generated.GetAgentStatus404JSONResponse{NotFoundJSONResponse: noAgent(req.Fqdn)}, nil
	default:
		return nil, err
	}
	return generated.GetAgentStatus200JSONResponse(s.agentDetail(ctx, agent)), nil
}

// SubmitChallenge answers POST /api/v1/agent/{fqdn}/challenge: the proof
// of key possession that makes the agent ACTIVE (ADR 0001). The body has
// passed the document's checks, so both fields are present; the registry
// decides whether they are the right answer. The codes and statuses are
// the hosted registry's for this route: 404 not_found for an agent the
// registry does not hold; 409 agent_not_in_verification for one that is
// not PROVISIONING, VERIFICATION in the status route's names; and 400
// for an answer the registry will not accept: challenge_not_found when
// the nonce is not the one outstanding, which the caller fixes by
// reading the status route again, challenge_expired, and
// signature_verification_failed for a signature the operational key did
// not make or that is not the shape of one, which is refused before the
// agent is looked up. The accepted answer sent again is 202 again, so a
// client that lost the first can retry.
func (s *server) SubmitChallenge(ctx context.Context, req generated.SubmitChallengeRequestObject) (generated.SubmitChallengeResponseObject, error) {
	if s.deps.Registry == nil {
		return nil, errNoRegistry
	}
	signature, err := registry.ParseSignature(req.Body.Signature)
	if err == nil {
		_, err = s.deps.Registry.AnswerChallenge(ctx, req.Fqdn, req.Body.Nonce, signature)
	}
	var refused *registry.TransitionError
	switch {
	case err == nil:
		return generated.SubmitChallenge202Response{}, nil
	case errors.Is(err, registry.ErrAgentNotFound), errors.Is(err, registry.ErrInvalidDomain):
		return generated.SubmitChallenge404JSONResponse{NotFoundJSONResponse: noAgent(req.Fqdn)}, nil
	case errors.As(err, &refused):
		return refuseChallenge(http.StatusConflict, codeAgentNotInVerification,
			fmt.Sprintf("agent must be in %s state, currently %s", generated.RegistryStatusVERIFICATION, registryStatus(refused.From))), nil
	case errors.Is(err, registry.ErrNonceMismatch):
		return refuseChallenge(http.StatusBadRequest, codeChallengeNotFound,
			"nonce does not match any active challenge; the status route reports the current one"), nil
	case errors.Is(err, registry.ErrChallengeExpired):
		return refuseChallenge(http.StatusBadRequest, codeChallengeExpired, "challenge window has passed"), nil
	case errors.Is(err, registry.ErrInvalidSignature):
		return refuseChallenge(http.StatusBadRequest, codeSignatureVerificationFailed,
			"signature invalid: not a base64url Ed25519 signature over the nonce by the agent's operational key"), nil
	default:
		return nil, err
	}
}

// noAgent is the 404 body of the agent routes: the route exists, the
// agent does not.
func noAgent(fqdn string) generated.NotFoundJSONResponse {
	return generated.NotFoundJSONResponse{Error: codeNotFound, Message: fmt.Sprintf("no agent is registered as %q", fqdn)}
}

// refuseChallenge is a refused answer in the contract's error shape, the
// status picking the generated type as refuseCreate does.
func refuseChallenge(status int, code, message string) generated.SubmitChallengeResponseObject {
	body := generated.ErrorResponse{Error: code, Message: message}
	switch status {
	case http.StatusBadRequest:
		return generated.SubmitChallenge400JSONResponse{BadRequestJSONResponse: generated.BadRequestJSONResponse(body)}
	case http.StatusConflict:
		return generated.SubmitChallenge409JSONResponse{WrongStateJSONResponse: generated.WrongStateJSONResponse(body)}
	default:
		return generated.SubmitChallengedefaultJSONResponse{StatusCode: status, Body: body}
	}
}

// agentDetail is the agent in the SDK's AgentDetail shape, with the fields
// this server has. status keeps the SDK's names and protocolStatus the
// spec state with its transition time (the plan's "Status names" rule).
// challenge and challenge_expires_at are present only while the agent is
// PROVISIONING with a challenge to answer, which is the only time the
// contract shows them; the revocation fields only when it is REVOKED. updated_at is the last transition, since
// a transition is the only thing that changes a stored agent today.
// managed is dnsid until slice 13 admits a self-managed agent, and
// dns_published stays false until slice 4 publishes the record; the fields
// the contract marks absent are left absent.
func (s *server) agentDetail(ctx context.Context, agent *registry.Agent) generated.AgentDetail {
	detail := generated.AgentDetail{
		Id:            agent.FQDN,
		Domain:        agent.FQDN,
		DomainDisplay: displayName(agent.FQDN),
		Status:        registryStatus(agent.State),
		ProtocolStatus: &generated.AgentProtocolStatus{
			State:            generated.ProtocolStatus(agent.State),
			LastTransitionAt: agent.LastTransitionAt,
		},
		StatusUrl:         requestOrigin(ctx) + statusPath(agent.FQDN),
		Managed:           generated.ManagedModeDnsid,
		PublicationConfig: s.publicationConfig(agent),
		CreatedAt:         agent.CreatedAt,
		UpdatedAt:         agent.LastTransitionAt,
	}
	if agent.Name != "" {
		detail.Name = &agent.Name
	}
	if c := agent.Challenge; c != nil && agent.State == dnsidlog.AgentStateProvisioning {
		detail.Challenge = &c.Nonce
		detail.ChallengeExpiresAt = &c.ExpiresAt
	}
	if agent.State == dnsidlog.AgentStateRevoked {
		reason := generated.ProtocolRevocationReason(agent.RevocationReason)
		detail.ProtocolStatus.RevocationReason = &reason
		detail.RevocationReason = &agent.RevocationReason
		detail.RevokedAt = &agent.LastTransitionAt
	}
	return detail
}

// refuseCreate is a refused registration in the contract's error shape.
// The strict server has one response type per declared status, so the
// status picks the type.
func refuseCreate(status int, code, message string) generated.CreateAgentResponseObject {
	body := generated.ErrorResponse{Error: code, Message: message}
	switch status {
	case http.StatusBadRequest:
		return generated.CreateAgent400JSONResponse{BadRequestJSONResponse: generated.BadRequestJSONResponse(body)}
	case http.StatusForbidden:
		return generated.CreateAgent403JSONResponse{ForbiddenJSONResponse: generated.ForbiddenJSONResponse(body)}
	case http.StatusConflict:
		return generated.CreateAgent409JSONResponse(body)
	default:
		return generated.CreateAgentdefaultJSONResponse{StatusCode: status, Body: body}
	}
}

// statusPath is the reference API's status route for an agent.
func statusPath(fqdn string) string {
	return "/api/v1/agent/" + url.PathEscape(fqdn) + "/status"
}

// displayName is the Unicode form of an FQDN, for domain_display. A name
// the IDNA tables cannot map is shown as it is.
func displayName(fqdn string) string {
	display, err := idna.Lookup.ToUnicode(fqdn)
	if err != nil {
		return fqdn
	}
	return display
}

// registryStatus maps a spec state to the status name the reference API
// reports, which keeps the SDK's names (the plan's "Status names" rule):
// VERIFICATION for PROVISIONING, VERIFIED for VERIFYING, READY for ACTIVE,
// and the spec's own name otherwise.
func registryStatus(state dnsidlog.AgentState) generated.RegistryStatus {
	switch state {
	case dnsidlog.AgentStateProvisioning:
		return generated.RegistryStatusVERIFICATION
	case dnsidlog.AgentStateVerifying:
		return generated.RegistryStatusVERIFIED
	case dnsidlog.AgentStateActive:
		return generated.RegistryStatusREADY
	default:
		return generated.RegistryStatus(state)
	}
}

// The paths of the spec surface on the hosts that serve them. They are
// this server's choice, not the draft's, and provisional: slice 3 lands
// the operational key document, slice 4 the entity key and status
// documents and the record's hosts, slice 7 the log.
const (
	operationalKeyPath = "/.well-known/jwks.json"
	entityKeyPath      = "/.well-known/dnsid/entity.jwks"
	statusDocumentPath = "/.well-known/dnsid/status/"
	logPath            = "/log"
)

// publicationConfig is what the record will carry for the agent, in the
// SDK's shape: the operational key on the agent's own name, the entity key
// on the entity's host, the status document and the log on the zone, all
// over HTTPS because the draft requires it and the operator's ingress
// terminates TLS. Slice 4 derives the hosts from configuration; this is
// its default, an operator who sets nothing. The log reference names the
// method and the log's prefix; slice 7 adds the scope and the agent's
// stream once a log exists.
func (s *server) publicationConfig(agent *registry.Agent) generated.PublicationConfig {
	zone, entity := s.deps.Registry.Zone(), s.deps.Registry.Entity()
	cfg := generated.PublicationConfig{
		PublishProfile: dnsid.DefaultPublishProfile,
		GovernanceId:   entity,
		KuUrl:          "https://" + agent.FQDN + operationalKeyPath,
		EkUrl:          "https://" + entity + entityKeyPath,
		StatusUrl:      "https://" + zone + statusDocumentPath + url.PathEscape(agent.FQDN),
		LogRef:         "c2sp-tlog:https://" + zone + logPath,
	}
	if agent.CapabilitiesURL != "" {
		cfg.CapabilitiesUrl = &agent.CapabilitiesURL
	}
	return cfg
}

// deref returns the string p points to, or "" for nil.
func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
