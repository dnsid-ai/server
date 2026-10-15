package server

import (
	"errors"
	"net/http"
	"strings"

	"github.com/dnsid-ai/server/registry"
)

// publishedRecordTTL is the TTL the signature route reports for the
// record: the local nameserver's. A hosted DNS provider publishes with its
// own TTL, so a relying party reads the TTL from DNS, not from here.
const publishedRecordTTL = 60

// GetIdentityRecord implements ServerInterface: POST /api/v1/agent/{fqdn}/record,
// the agent's unsigned canonical record as dnsid-go computes it, for a
// caller that wants to see or sign what the registry publishes. This
// server has one entity key, so signingKid must be its kid or empty.
func (s *server) GetIdentityRecord(w http.ResponseWriter, r *http.Request, fqdn FQDN) {
	var req GetIdentityRecordJSONRequestBody
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, codeInvalidRequest, err.Error())
		return
	}
	agent, ok := s.lookupAgent(w, r, fqdn)
	if !ok {
		return
	}
	kid, err := s.registry.EntityKeyID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, codeInternal, "the entity key cannot be used")
		return
	}
	if req.SigningKid != "" && req.SigningKid != kid {
		writeError(w, http.StatusBadRequest, codeSigningKeyUnknown, "this registry signs records with the entity key "+kid+", not "+req.SigningKid)
		return
	}
	rec, err := s.registry.UnsignedRecord(agent)
	if err != nil {
		writeError(w, http.StatusInternalServerError, codeInternal, "building the record failed: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, IdentityRecordResponse{
		FQDN:             agent.FQDN,
		CanonicalContent: string(rec.CanonicalContent()),
		SigningKid:       kid,
		Tags:             rec.Tags(),
	})
}

// SubmitSignature implements ServerInterface: POST /api/v1/agent/{fqdn}/signature,
// the signed record the registry publishes for the agent. With no
// signature in the body the registry signs with its entity key, which is
// what a managed registry does for every agent it hosts; a signature that
// is given must be the entity key's own over the canonical content, so a
// caller holding the same key can drive the SDK's client-controlled flow,
// and anything else is refused.
func (s *server) SubmitSignature(w http.ResponseWriter, r *http.Request, fqdn FQDN) {
	var req SubmitSignatureJSONRequestBody
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, codeInvalidRequest, err.Error())
		return
	}
	agent, ok := s.lookupAgent(w, r, fqdn)
	if !ok {
		return
	}
	rec, err := s.registry.UnsignedRecord(agent)
	if err != nil {
		writeError(w, http.StatusInternalServerError, codeInternal, "building the record failed: "+err.Error())
		return
	}
	if req.Signature != "" {
		if err := s.registry.VerifyRecordSignature(rec.CanonicalContent(), req.Signature); err != nil {
			writeError(w, http.StatusBadRequest, codeSignatureInvalid, err.Error())
			return
		}
		rec.Signature = strings.TrimRight(req.Signature, "=")
	} else if err := s.registry.SignRecord(rec); err != nil {
		writeError(w, http.StatusInternalServerError, codeInternal, "signing the record failed")
		return
	}
	txt, err := rec.MarshalTXT()
	if err != nil {
		writeError(w, http.StatusInternalServerError, codeInternal, "the record is not valid: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, SignatureResponse{
		FQDN:    agent.FQDN,
		Status:  statusName(agent.State),
		Records: []DNSRecord{{Name: "_dnsid." + agent.FQDN, Type: "TXT", Value: txt, TTL: publishedRecordTTL}},
	})
}

// lookupAgent finds the agent of a route under /api/v1/agent/{fqdn} and
// answers 404 or 500 itself when it cannot; ok reports whether the
// handler may go on.
func (s *server) lookupAgent(w http.ResponseWriter, r *http.Request, fqdn string) (agent *registry.Agent, ok bool) {
	agent, _, err := s.registry.Lookup(r.Context(), fqdn)
	switch {
	case err == nil:
		return agent, true
	case errors.Is(err, registry.ErrNotFound):
		writeError(w, http.StatusNotFound, codeAgentNotFound, "no agent named "+fqdn)
	default:
		writeError(w, http.StatusInternalServerError, codeInternal, "reading the agent failed")
	}
	return nil, false
}
