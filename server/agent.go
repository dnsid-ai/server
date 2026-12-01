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

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"golang.org/x/net/idna"

	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/server/generated"
)

// errNoRegistry is what the agent routes return from a server built with
// no Registry.
var errNoRegistry = errors.New("server: no registry configured")

// CreateAgent answers POST /v2/agent: it registers a managed agent in
// PROVISIONING and answers its ISSUANCE entry, which the agent
// countersigns and submits to become ACTIVE (ADR 0001). A self-managed
// registration is self_managed_disabled until slice 13.
func (s *server) CreateAgent(ctx context.Context, req generated.CreateAgentRequestObject) (generated.CreateAgentResponseObject, error) {
	if s.deps.Registry == nil {
		return nil, errNoRegistry
	}
	body := *req.Body
	if body.Managed != nil && !*body.Managed {
		return s.refuseCreate(http.StatusForbidden, keySelfManagedDisabled,
			"this server registers managed agents only; send managed: true or leave it out"), nil
	}
	if body.PublicKey == nil {
		return s.refuseCreate(http.StatusBadRequest, keyInvalidPublicKey,
			"public_key is required for a managed agent: its operational public key as a JWK"), nil
	}
	raw, err := json.Marshal(body.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("encoding public_key: %w", err)
	}
	key, err := registry.ParseOperationalKey(raw)
	if err != nil {
		return s.refuseCreate(http.StatusBadRequest, keyInvalidPublicKey, err.Error()), nil
	}
	agent, entry, err := s.deps.Registry.CreateAndPrepare(ctx, registry.CreateRequest{
		Domain:          deref(body.Domain),
		Name:            deref(body.Name),
		CapabilitiesURL: deref(body.CapabilitiesUrl),
		OperationalKey:  key,
	})
	switch {
	case err == nil:
	case errors.Is(err, registry.ErrAgentExists):
		return s.refuseCreate(http.StatusConflict, keyAgentExists, err.Error()), nil
	case errors.Is(err, registry.ErrInvalidOperationalKey):
		return s.refuseCreate(http.StatusBadRequest, keyInvalidPublicKey, err.Error()), nil
	case errors.Is(err, registry.ErrDomainOutsideZone):
		return s.refuseCreate(http.StatusBadRequest, keyDomainOutsideZone,
			fmt.Sprintf("no zone this registry holds covers %s", deref(body.Domain))), nil
	case errors.Is(err, registry.ErrDomainReserved):
		return s.refuseCreate(http.StatusBadRequest, keyDomainReserved, err.Error()), nil
	case errors.Is(err, registry.ErrApexNeedsAddress):
		return s.refuseCreate(http.StatusBadRequest, keyApexNeedsAddress, err.Error()), nil
	case errors.Is(err, registry.ErrInvalidDomain):
		return s.refuseCreate(http.StatusBadRequest, keyInvalidDomain, err.Error()), nil
	case errors.Is(err, registry.ErrInvalidCapabilitiesURL):
		return s.refuseCreate(http.StatusBadRequest, keyInvalidCapabilities, err.Error()), nil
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
		IssuanceEntry:     entry,
	}
	if agent.Name != "" {
		created.Name = &agent.Name
	}
	return created, nil
}

// GetAgentStatus answers GET /v2/agent/{fqdn}/status with the agent in
// the contract's AgentDetail shape, with its chain head and
// chain_record_status. A name the registry does not hold, or that is not a
// name at all, is 404 not_found, since the route exists and the agent does
// not.
func (s *server) GetAgentStatus(ctx context.Context, req generated.GetAgentStatusRequestObject) (generated.GetAgentStatusResponseObject, error) {
	if s.deps.Registry == nil {
		return nil, errNoRegistry
	}
	status, err := s.deps.Registry.Status(ctx, req.Fqdn)
	switch {
	case err == nil:
	case errors.Is(err, registry.ErrAgentNotFound), errors.Is(err, registry.ErrInvalidDomain):
		return generated.GetAgentStatus404JSONResponse{NotFoundJSONResponse: s.noAgent(req.Fqdn)}, nil
	default:
		return nil, err
	}
	return generated.GetAgentStatus200JSONResponse(s.agentDetail(ctx, status)), nil
}

// noAgent is the 404 body of the agent routes: the route exists, the
// agent does not.
func (s *server) noAgent(fqdn string) generated.NotFoundJSONResponse {
	return generated.NotFoundJSONResponse(s.codes.body(keyNotFound, fmt.Sprintf("no agent is registered as %q", fqdn)))
}

// agentDetail is the agent in the SDK's AgentDetail shape, with the fields
// this server has. status keeps the SDK's names and protocolStatus the
// spec state with its transition time (the plan's "Status names" rule).
// The revocation fields are present only when the agent is REVOKED.
// updated_at is the last transition, since a transition is the only
// thing that changes a stored agent today.
// managed is dnsid until slice 13 admits a self-managed agent, and
// dns_published is dnsPublished; the fields the contract marks absent
// are left absent.
func (s *server) agentDetail(ctx context.Context, status *registry.AgentStatus) generated.AgentDetail {
	agent := status.Agent
	created, transition := wireTime(agent.CreatedAt), wireTime(agent.LastTransitionAt)
	detail := generated.AgentDetail{
		Id:            agent.FQDN,
		Domain:        agent.FQDN,
		DomainDisplay: displayName(agent.FQDN),
		Status:        agentRegistryStatus(status),
		ProtocolStatus: &generated.AgentProtocolStatus{
			State:            generated.ProtocolStatus(agent.State),
			LastTransitionAt: transition,
		},
		StatusUrl:         requestOrigin(ctx) + statusPath(agent.FQDN),
		Managed:           generated.ManagedModeDnsid,
		DnsPublished:      dnsPublished(status),
		PublicationConfig: s.publicationConfig(agent),
		CreatedAt:         created,
		UpdatedAt:         transition,
	}
	if agent.Name != "" {
		detail.Name = &agent.Name
	}
	if h := status.Head; h != nil {
		detail.ChainHead = &generated.ChainHead{Type: generated.LogEventType(h.Type), Index: h.Index, EventId: h.EventID, Lr: h.LogRef}
	}
	if record, ok := chainRecordStatus(status); ok {
		detail.ChainRecordStatus = &record
	}
	if agent.State == dnsidlog.AgentStateRevoked {
		reason := generated.ProtocolRevocationReason(agent.RevocationReason)
		detail.ProtocolStatus.RevocationReason = &reason
		detail.RevocationReason = &agent.RevocationReason
		detail.RevokedAt = &transition
	}
	return detail
}

// dnsPublished reports whether the agent's state and queue call for its
// records in DNS: true when ACTIVE, and when PROVISIONING with its
// ISSUANCE queued. It is best effort; a client can query DNS.
func dnsPublished(status *registry.AgentStatus) bool {
	switch status.Agent.State {
	case dnsidlog.AgentStateActive:
		return true
	case dnsidlog.AgentStateProvisioning:
		return status.Pending != "" // a PROVISIONING agent's queue starts at its ISSUANCE
	}
	return false
}

// refuseCreate is a refused registration in the contract's error shape.
// The strict server has one response type per declared status, so the
// status picks the type.
func (s *server) refuseCreate(status int, key errorKey, message string) generated.CreateAgentResponseObject {
	body := s.codes.body(key, message)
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
	return "/v2/agent/" + url.PathEscape(fqdn) + "/status"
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

// pendingRecord and settledRecord name chain_record_status after the last
// queued entry, or after the head when nothing is queued.
var (
	pendingRecord = map[dnsidlog.LogEventType]generated.AgentDetailChainRecordStatus{
		dnsidlog.LogEventIssuance:    generated.AgentDetailChainRecordStatusIssuancePending,
		dnsidlog.LogEventKeyRotation: generated.AgentDetailChainRecordStatusKeyRotationPending,
		dnsidlog.LogEventRevocation:  generated.AgentDetailChainRecordStatusRevocationPending,
		dnsidlog.LogEventRetirement:  generated.AgentDetailChainRecordStatusRetirementPending,
	}
	settledRecord = map[dnsidlog.LogEventType]generated.AgentDetailChainRecordStatus{
		dnsidlog.LogEventIssuance:    generated.AgentDetailChainRecordStatusActive,
		dnsidlog.LogEventKeyRotation: generated.AgentDetailChainRecordStatusActive,
		dnsidlog.LogEventRevocation:  generated.AgentDetailChainRecordStatusRevoked,
		dnsidlog.LogEventRetirement:  generated.AgentDetailChainRecordStatusRetired,
	}
)

// chainRecordStatus is where the agent's log entries stand, and false
// while it has none.
func chainRecordStatus(status *registry.AgentStatus) (generated.AgentDetailChainRecordStatus, bool) {
	switch {
	case status.Pending != "":
		record, ok := pendingRecord[status.Pending]
		return record, ok
	case status.Head != nil:
		record, ok := settledRecord[status.Head.Type]
		return record, ok
	}
	return "", false
}

// agentRegistryStatus is the agent's status in the reference API's names:
// registryStatus of its state, except that a cancelled agent is CANCELLED.
func agentRegistryStatus(status *registry.AgentStatus) generated.RegistryStatus {
	if status.Agent.Cancelled {
		return generated.RegistryStatusCANCELLED
	}
	return registryStatus(status.Agent.State)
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

// wireTime is t as the contract answers it, UTC to the whole second, so
// that an agent stored before the registry truncated its times reads the same.
func wireTime(t time.Time) time.Time { return t.UTC().Truncate(time.Second) }
