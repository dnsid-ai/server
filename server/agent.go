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
	codeDomainReserved      = "domain_reserved"
	codeApexNeedsAddress    = "apex_needs_address"
	codeInvalidPublicKey    = "invalid_public_key"
	codeInvalidCapabilities = "invalid_capabilities_url"
	codeAgentExists         = "agent_exists"
	codeNotFound            = "not_found"
	codeMethodNotAllowed    = "method_not_allowed"
)

// errNoRegistry is what the agent routes return from a server built with
// no Registry.
var errNoRegistry = errors.New("server: no registry configured")

// CreateAgent answers POST /api/v1/agent: it registers a managed agent
// under the managed zone in PROVISIONING (ADR 0001); step 5.3's ISSUANCE
// entry makes it ACTIVE. A self-managed registration is refused with
// self_managed_disabled until
// slice 13 lands the option. The body has passed the document's checks;
// what the document cannot say, that a managed agent needs a key and that
// a domain must sit at or under a held zone and not be the entity or the
// API's host, is checked here and in the registry.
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
			fmt.Sprintf("no zone this registry holds covers %s", deref(body.Domain))), nil
	case errors.Is(err, registry.ErrDomainReserved):
		return refuseCreate(http.StatusBadRequest, codeDomainReserved, err.Error()), nil
	case errors.Is(err, registry.ErrApexNeedsAddress):
		return refuseCreate(http.StatusBadRequest, codeApexNeedsAddress, err.Error()), nil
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

// noAgent is the 404 body of the agent routes: the route exists, the
// agent does not.
func noAgent(fqdn string) generated.NotFoundJSONResponse {
	return generated.NotFoundJSONResponse{Error: codeNotFound, Message: fmt.Sprintf("no agent is registered as %q", fqdn)}
}

// agentDetail is the agent in the SDK's AgentDetail shape, with the fields
// this server has. status keeps the SDK's names and protocolStatus the
// spec state with its transition time (the plan's "Status names" rule).
// The revocation fields are present only when the agent is REVOKED.
// updated_at is the last transition, since a transition is the only
// thing that changes a stored agent today.
// managed is dnsid until slice 13 admits a self-managed agent, and
// dns_published is whether the state is one whose records are in DNS;
// the fields the contract marks absent are left absent.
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
		DnsPublished:      registry.Published(agent.State),
		PublicationConfig: s.publicationConfig(agent),
		CreatedAt:         agent.CreatedAt,
		UpdatedAt:         agent.LastTransitionAt,
	}
	if agent.Name != "" {
		detail.Name = &agent.Name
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
// VERIFICATION for PROVISIONING, VERIFIED for VERIFYING, which this
// registry never enters, READY for ACTIVE, and the spec's own name
// otherwise.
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

// eventType maps a transition to the event type the reference API
// reports, which keeps the SDK's names: CREATED for the registration,
// PENDING to PROVISIONING, since that is the event a client reading a
// timeline looks for first, and the registry status name of the state
// entered for every other transition (READY, RETIRED, REVOKED).
func eventType(e *registry.Event) generated.EventType {
	if e.From == dnsidlog.AgentStatePending && e.To == dnsidlog.AgentStateProvisioning {
		return generated.EventTypeCREATED
	}
	return generated.EventType(registryStatus(e.To))
}

// publicationConfig is what the record will carry for the agent, in the
// SDK's shape: the registry's derivation of the hosts, all over HTTPS
// because the draft requires it and the operator's ingress terminates
// TLS. Slice 7 adds the log's scope and the agent's stream to the log
// reference once a log exists.
func (s *server) publicationConfig(agent *registry.Agent) generated.PublicationConfig {
	pub := s.deps.Registry.Publication(agent)
	cfg := generated.PublicationConfig{
		PublishProfile: dnsid.DefaultPublishProfile,
		GovernanceId:   pub.GovernanceID,
		KuUrl:          pub.OperationalKeyURL,
		EkUrl:          pub.EntityKeyURL,
		StatusUrl:      pub.StatusURL,
		LogRef:         pub.LogRef,
	}
	if pub.CapabilitiesURL != "" {
		cfg.CapabilitiesUrl = &pub.CapabilitiesURL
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
