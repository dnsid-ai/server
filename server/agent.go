package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/dnsid-ai/server/registry"
)

// defaultEnvironment is the one environment this server has. dnsid-go
// sends "production" or "sandbox" and reads it back from the detail; there
// is nothing here to separate, so every agent is in production.
const defaultEnvironment = "production"

// publishProfile is the publication profile of every record this server
// builds: dnsid-go's DefaultPublishProfile, which the SDK requires of a
// registration response. A test checks the two agree.
const publishProfile = "dnsid-draft-01"

// Workflow statuses as the SDK names them. The reference API's status
// field keeps these so existing clients keep working; the specification
// state travels beside it in protocolStatus (implementation plan, "Status
// names").
const (
	statusReady        = "READY"
	statusVerification = "VERIFICATION"
)

// statusName maps a specification state onto the SDK's workflow status.
// ACTIVE is READY and PROVISIONING is VERIFICATION; the other states are
// their own names, which the SDK's wait loop accepts as terminal.
func statusName(state registry.State) string {
	switch state {
	case registry.StateActive:
		return statusReady
	case registry.StateProvisioning:
		return statusVerification
	default:
		return string(state)
	}
}

// CreateAgent implements ServerInterface: POST /api/v1/agent. It decodes
// dnsid-go's request and hands it to the registry, which assigns the
// name, stores the agent and issues its challenge in one transaction. The
// challenge itself is read from the status route, as the SDK expects.
// managed: true, which dnsid-go sends for a registry-hosted agent, is the
// main path. managed absent or false with a domain is a self-managed
// agent on its own name, which is refused with self_managed_disabled
// unless Deps.AllowSelfManaged is set.
func (s *server) CreateAgent(w http.ResponseWriter, r *http.Request, _ CreateAgentParams) {
	var req CreateAgentJSONRequestBody
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, codeInvalidRequest, err.Error())
		return
	}
	if !req.Managed && !s.deps.AllowSelfManaged {
		writeError(w, http.StatusForbidden, codeSelfManagedDisabled, "this server registers managed agents only; send managed: true")
		return
	}
	if !req.Managed && req.Domain == "" {
		writeError(w, http.StatusBadRequest, codeInvalidRequest, "domain is required for a self-managed agent: the name it hosts its operational key on")
		return
	}
	if len(req.PublicKey) == 0 {
		writeError(w, http.StatusBadRequest, codeInvalidRequest, "public_key is required")
		return
	}
	if req.Managed && req.RootDomain != "" && !sameName(req.RootDomain, s.deps.Zone) {
		writeError(w, http.StatusBadRequest, codeInvalidName, "root_domain "+req.RootDomain+" is not the managed zone "+s.deps.Zone)
		return
	}
	if req.GovernanceDomain != "" && !sameName(req.GovernanceDomain, s.deps.Entity) {
		writeError(w, http.StatusBadRequest, codeInvalidRequest, "governance_domain "+req.GovernanceDomain+" is not the entity "+s.deps.Entity)
		return
	}
	key, err := json.Marshal(req.PublicKey)
	if err != nil {
		writeError(w, http.StatusBadRequest, codeInvalidPublicKey, "public_key is not a JWK object")
		return
	}

	agent, _, err := s.registry.Register(r.Context(), registry.Registration{
		Name:           req.Name,
		Domain:         req.Domain,
		SelfManaged:    !req.Managed,
		OperationalKey: key,
		Actor:          actor(r),
	})
	switch {
	case err == nil:
	case errors.Is(err, registry.ErrNoZone):
		writeError(w, http.StatusServiceUnavailable, codeZoneNotConfigured, "this server has no managed zone to register agents under")
		return
	case errors.Is(err, registry.ErrInvalidName):
		writeError(w, http.StatusBadRequest, codeInvalidName, err.Error())
		return
	case errors.Is(err, registry.ErrInvalidKey):
		writeError(w, http.StatusBadRequest, codeInvalidPublicKey, err.Error())
		return
	case errors.Is(err, registry.ErrAlreadyExists):
		writeError(w, http.StatusConflict, codeAgentExists, err.Error())
		return
	default:
		writeError(w, http.StatusInternalServerError, codeInternal, "registering the agent failed")
		return
	}

	origin := s.issuer.issuerURL(r)
	writeJSON(w, http.StatusCreated, AgentCreated{
		ID:                agent.FQDN,
		Domain:            agent.FQDN,
		DomainDisplay:     agent.FQDN,
		Name:              s.agentName(agent.FQDN),
		Status:            statusName(agent.State),
		StatusURL:         statusURL(origin, agent.FQDN),
		PublicationConfig: s.publicationConfig(agent),
		OIDCIssuerURL:     origin,
	})
}

// GetAgentStatus implements ServerInterface: GET /api/v1/agent/{fqdn}/status,
// the registry's view of one agent in dnsid-go's AgentDetail shape. The
// challenge and its expiry are present only while the agent is in
// PROVISIONING, which is how the SDK learns what to sign.
func (s *server) GetAgentStatus(w http.ResponseWriter, r *http.Request, fqdn FQDN) {
	agent, challenge, err := s.registry.Lookup(r.Context(), fqdn)
	switch {
	case err == nil:
	case errors.Is(err, registry.ErrNotFound):
		writeError(w, http.StatusNotFound, codeAgentNotFound, "no agent named "+fqdn)
		return
	default:
		writeError(w, http.StatusInternalServerError, codeInternal, "reading the agent failed")
		return
	}

	origin := s.issuer.issuerURL(r)
	detail := AgentDetail{
		ID:            agent.FQDN,
		Domain:        agent.FQDN,
		DomainDisplay: agent.FQDN,
		Name:          s.agentName(agent.FQDN),
		Environment:   defaultEnvironment,
		Status:        statusName(agent.State),
		StatusURL:     statusURL(origin, agent.FQDN),
		Managed:       managedName(agent),
		DNSPublished:  agent.Published(),
		ProtocolStatus: AgentStatus{
			State:            AgentState(agent.State),
			LastTransitionAt: agent.LastTransitionAt,
			RevocationReason: string(agent.RevocationReason),
		},
		RevocationReason:  string(agent.RevocationReason),
		PublicationConfig: s.publicationConfig(agent),
		CreatedAt:         agent.CreatedAt,
		UpdatedAt:         agent.UpdatedAt,
	}
	if challenge != nil {
		detail.Challenge = challenge.Nonce
		detail.ChallengeExpiresAt = challenge.ExpiresAt
	}
	if agent.State == registry.StateRevoked {
		detail.RevokedAt = agent.LastTransitionAt
	}
	writeJSON(w, http.StatusOK, detail)
}

// SubmitChallenge implements ServerInterface: POST /api/v1/agent/{fqdn}/challenge,
// the agent's answer to its registration challenge. The registry checks
// the nonce, its expiry and the signature under the agent's operational
// key. For a self-managed agent it also fetches the key set from the
// agent's own host and requires the registered key in it. It then
// consumes the nonce and moves the agent to ACTIVE in one transaction. A
// right answer is 202 with no body, as dnsid-go expects.
func (s *server) SubmitChallenge(w http.ResponseWriter, r *http.Request, fqdn FQDN) {
	var req SubmitChallengeJSONRequestBody
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, codeInvalidRequest, err.Error())
		return
	}
	if req.Nonce == "" || req.Signature == "" {
		writeError(w, http.StatusBadRequest, codeInvalidRequest, "nonce and signature are required")
		return
	}
	signature, err := decodeBase64URL(req.Signature)
	if err != nil {
		writeError(w, http.StatusBadRequest, codeInvalidRequest, "signature is not base64url: "+err.Error())
		return
	}

	_, err = s.registry.AnswerChallenge(r.Context(), fqdn, req.Nonce, signature)
	switch {
	case err == nil:
		w.WriteHeader(http.StatusAccepted)
	case errors.Is(err, registry.ErrNotFound):
		writeError(w, http.StatusNotFound, codeAgentNotFound, "no agent named "+fqdn)
	case errors.Is(err, registry.ErrTransition):
		writeError(w, http.StatusConflict, codeAgentNotProvisioning, err.Error())
	case errors.Is(err, registry.ErrChallengeMismatch):
		writeError(w, http.StatusBadRequest, codeChallengeMismatch, err.Error())
	case errors.Is(err, registry.ErrChallengeExpired):
		writeError(w, http.StatusBadRequest, codeChallengeExpired, err.Error())
	case errors.Is(err, registry.ErrSignatureInvalid), errors.Is(err, registry.ErrInvalidKey):
		writeError(w, http.StatusBadRequest, codeSignatureInvalid, err.Error())
	case errors.Is(err, registry.ErrOperationalKeyUnreachable):
		writeError(w, http.StatusBadRequest, codeOperationalKeyUnreachable, err.Error())
	case errors.Is(err, registry.ErrOperationalKeyMismatch):
		writeError(w, http.StatusBadRequest, codeOperationalKeyMismatch, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, codeInternal, "checking the challenge failed")
	}
}

// RejectAgent implements ServerInterface: POST /api/v1/agent/{fqdn}/reject,
// an admin turning away a registration that has not answered its
// challenge. The registry moves the agent to REVOKED with the reason
// policyViolation and withdraws the challenge. The answer is the SDK's
// lifecycle shape with the status REVOKED, since the specification has no
// rejected state. 409 outside PROVISIONING, 404 for an unknown agent; the
// admin role is enforced by the route table before this runs.
func (s *server) RejectAgent(w http.ResponseWriter, r *http.Request, fqdn FQDN) {
	agent, err := s.registry.Reject(r.Context(), fqdn, actor(r))
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, LifecycleResponse{
			ID:         agent.FQDN,
			Status:     statusName(agent.State),
			StatusNote: "registration rejected; revoked with reason " + string(agent.RevocationReason),
		})
	case errors.Is(err, registry.ErrNotFound):
		writeError(w, http.StatusNotFound, codeAgentNotFound, "no agent named "+fqdn)
	case errors.Is(err, registry.ErrTransition):
		writeError(w, http.StatusConflict, codeAgentNotProvisioning, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, codeInternal, "rejecting the agent failed")
	}
}

// decodeBase64URL decodes unpadded base64url, and padded base64url for a
// client that pads.
func decodeBase64URL(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

// sameName reports whether two names are the same after normalisation.
func sameName(a, b string) bool {
	na, err := registry.NormalizeFQDN(a)
	if err != nil {
		return false
	}
	nb, err := registry.NormalizeFQDN(b)
	if err != nil {
		return false
	}
	return na == nb
}

// agentName is the part of the agent's FQDN below the zone; a self-managed
// agent's name is not below it, so its name is its whole FQDN.
func (s *server) agentName(fqdn string) string {
	return strings.TrimSuffix(fqdn, "."+s.deps.Zone)
}

// managedName is the SDK's word for who hosts the agent's documents:
// dnsid for a managed agent, self for one that hosts its own key.
func managedName(agent *registry.Agent) AgentDetailManaged {
	if agent.SelfManaged {
		return Self
	}
	return Dnsid
}

// statusURL is where the agent's detail is read from.
func statusURL(origin, fqdn string) string {
	return origin + "/api/v1/agent/" + url.PathEscape(fqdn) + "/status"
}

// publicationConfig says who hosts what for the agent: the URLs its
// record carries. The operational key is on the agent's own name, the
// entity key on the entity's host, the log reference names the agent's
// stream in this server's log, and the status document (su) is on the
// base URL. The registry derives them from its hosting configuration; a
// log reference
// the configuration cannot make valid is reported empty rather than
// wrong. The top-level status_url of the create and status responses is
// the reference API's detail route instead, which is what the SDK polls.
func (s *server) publicationConfig(agent *registry.Agent) PublicationConfig {
	logRef, _ := s.registry.LogRef(agent)
	return PublicationConfig{
		PublishProfile: publishProfile,
		GovernanceID:   s.deps.Entity,
		KuURL:          s.registry.AgentKeyURL(agent),
		EkURL:          s.registry.EntityKeyURL(),
		LogRef:         logRef,
		StatusURL:      s.registry.StatusURL(agent.FQDN),
	}
}
