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
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"golang.org/x/net/idna"

	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/server/generated"
)

// errNoRegistry is what the agent routes return from a server built with
// no Registry.
var errNoRegistry = errors.New("server: no registry configured")

// CreateAgent answers POST /v2/agent: it registers a managed agent in
// PROVISIONING and answers it with its ISSUANCE entry, which the agent
// countersigns and submits to become ACTIVE (ADR 0001).
func (s *server) CreateAgent(ctx context.Context, req generated.CreateAgentRequestObject) (generated.CreateAgentResponseObject, error) {
	if s.deps.Registry == nil {
		return nil, errNoRegistry
	}
	body := *req.Body
	if body.PublicKey == nil {
		return s.refuseCreate(http.StatusBadRequest, keyInvalidPublicKey,
			"public_key is required: the agent's operational public key as a JWK"), nil
	}
	raw, err := json.Marshal(body.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("encoding public_key: %w", err)
	}
	key, err := registry.ParseOperationalKey(raw)
	if err != nil {
		return s.refuseCreate(http.StatusBadRequest, keyInvalidPublicKey, err.Error()), nil
	}
	status, entry, err := s.deps.Registry.CreateAndPrepare(ctx, registry.CreateRequest{
		FQDN:            deref(body.Fqdn),
		DisplayName:     deref(body.DisplayName),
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
			fmt.Sprintf("no zone this registry holds covers %s", deref(body.Fqdn))), nil
	case errors.Is(err, registry.ErrDomainReserved):
		return s.refuseCreate(http.StatusBadRequest, keyDomainReserved, err.Error()), nil
	case errors.Is(err, registry.ErrApexNeedsAddress):
		return s.refuseCreate(http.StatusBadRequest, keyApexNeedsAddress, err.Error()), nil
	case errors.Is(err, registry.ErrInvalidDomain):
		return s.refuseCreate(http.StatusBadRequest, keyInvalidDomain, err.Error()), nil
	case errors.Is(err, registry.ErrInvalidCapabilitiesURL):
		return s.refuseCreate(http.StatusBadRequest, keyInvalidCapabilities, err.Error()), nil
	case errors.Is(err, registry.ErrEntryBusy):
		return generated.CreateAgent503JSONResponse{BusyJSONResponse: s.busy()}, nil
	default:
		return nil, err
	}
	return generated.CreateAgent201JSONResponse(registered(s.agent(status), entry)), nil
}

// registered is the agent a registration answers, with its ISSUANCE
// entry.
func registered(a generated.Agent, entry []byte) generated.RegisteredAgent {
	return generated.RegisteredAgent{
		Fqdn:             a.Fqdn,
		FqdnDisplay:      a.FqdnDisplay,
		Zone:             a.Zone,
		DisplayName:      a.DisplayName,
		StreamId:         a.StreamId,
		State:            a.State,
		Cancelled:        a.Cancelled,
		LastTransitionAt: a.LastTransitionAt,
		RevocationReason: a.RevocationReason,
		CreatedAt:        a.CreatedAt,
		Record:           a.Record,
		Dns:              a.Dns,
		ChainHead:        a.ChainHead,
		PendingEntries:   a.PendingEntries,
		IssuanceEntry:    entry,
	}
}

// GetAgent answers GET /v2/agent/{fqdn}/status with the name's current agent. A
// name the registry does not hold, or that is not a name at all, is 404
// not_found, since the route exists and the agent does not.
func (s *server) GetAgent(ctx context.Context, req generated.GetAgentRequestObject) (generated.GetAgentResponseObject, error) {
	if s.deps.Registry == nil {
		return nil, errNoRegistry
	}
	status, err := s.deps.Registry.Status(ctx, req.Fqdn)
	switch {
	case err == nil:
	case errors.Is(err, registry.ErrAgentNotFound), errors.Is(err, registry.ErrInvalidDomain):
		return generated.GetAgent404JSONResponse{NotFoundJSONResponse: s.noAgent(req.Fqdn)}, nil
	default:
		return nil, err
	}
	return generated.GetAgent200JSONResponse(s.agent(status)), nil
}

// noAgent is the 404 body of the agent routes: the route exists, the
// agent does not.
func (s *server) noAgent(fqdn string) generated.NotFoundJSONResponse {
	return generated.NotFoundJSONResponse(s.codes.body(keyNotFound, fmt.Sprintf("no agent is registered as %q", fqdn)))
}

// agent is the agent in the contract's Agent shape, which every agent
// route answers. revocation_reason is present only when the agent is
// REVOKED.
func (s *server) agent(status *registry.AgentStatus) generated.Agent {
	agent := status.Agent
	a := generated.Agent{
		Fqdn:             agent.FQDN,
		FqdnDisplay:      displayName(agent.FQDN),
		Zone:             agent.Zone,
		StreamId:         agent.StreamID,
		State:            generated.AgentState(agent.State),
		Cancelled:        agent.Cancelled,
		LastTransitionAt: wireTime(agent.LastTransitionAt),
		CreatedAt:        wireTime(agent.CreatedAt),
		Record:           s.record(agent),
		Dns:              generated.DNSState(status.DNS),
		PendingEntries:   make([]generated.PendingEntry, 0, len(status.Pending)),
	}
	if agent.DisplayName != "" {
		a.DisplayName = &agent.DisplayName
	}
	if h := status.Head; h != nil {
		a.ChainHead = &generated.ChainHead{
			Type:     generated.LogEventType(h.Type),
			Seq:      h.Sequence,
			Index:    h.Index,
			EventId:  h.EventID,
			EventRef: h.LogRef,
		}
		if h.EntryHash != "" {
			a.ChainHead.EntryHash = &h.EntryHash
		}
	}
	for _, p := range status.Pending {
		a.PendingEntries = append(a.PendingEntries, generated.PendingEntry{
			Type:      generated.LogEventType(p.Type),
			Seq:       p.Sequence,
			EventId:   p.EventID,
			EntryHash: p.EntryHash,
			QueuedAt:  wireTime(p.QueuedAt),
			Attempts:  p.Attempts,
		})
	}
	if agent.State == dnsidlog.AgentStateRevoked && !agent.Cancelled {
		reason := generated.RevocationReason(agent.RevocationReason)
		a.RevocationReason = &reason
	}
	return a
}

// refuseCreate is a refused registration in the contract's error shape.
// The strict server has one response type per declared status, so the
// status picks the type.
func (s *server) refuseCreate(status int, key errorKey, message string) generated.CreateAgentResponseObject {
	body := s.codes.body(key, message)
	switch status {
	case http.StatusBadRequest:
		return generated.CreateAgent400JSONResponse{BadRequestJSONResponse: generated.BadRequestJSONResponse(body)}
	case http.StatusConflict:
		return generated.CreateAgent409JSONResponse(body)
	default:
		return generated.CreateAgentdefaultJSONResponse{StatusCode: status, Body: body}
	}
}

// displayName is the Unicode form of an FQDN, for fqdn_display. A name
// the IDNA tables cannot map is shown as it is.
func displayName(fqdn string) string {
	display, err := idna.Lookup.ToUnicode(fqdn)
	if err != nil {
		return fqdn
	}
	return display
}

// record is what the agent's record carries, keyed by its tags, read from
// the record the registry publishes so the two cannot differ.
func (s *server) record(agent *registry.Agent) generated.Record {
	rec := s.deps.Registry.Record(agent)
	record := generated.Record{
		V:  rec.Version,
		Ku: rec.KeyURI,
		Ek: rec.EntityKeyURI,
		Su: rec.StatusURI,
		Lr: rec.LogRef,
		Gi: rec.GovernanceID,
	}
	if rec.Capabilities != "" {
		record.Cu = &rec.Capabilities
	}
	return record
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
