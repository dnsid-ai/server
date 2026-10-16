package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"

	"github.com/dnsid-ai/server/registry"
)

// LogWriter is the transparency log's write side as the handlers call it:
// one method, which appends an entry and returns its index after a
// published checkpoint covers it. *tlog.Log implements it beside Log. The
// interface lives here because this package is its only consumer, and it
// is separate from Log so the read surface can be served from a log
// nothing here may write to.
type LogWriter interface {
	Append(ctx context.Context, entry []byte) (uint64, error)
}

// maxEntryBytes is the largest entry the C2SP DNSid profile allows, and
// so the largest body the submission route reads.
const maxEntryBytes = 65535

// logReferenceHeader carries the lr a prepared entry belongs to, which
// dnsid-go's client checks against the stream it expects before signing.
const logReferenceHeader = "DNSID-Log-Reference"

// logEntries writes the agents' lifecycle streams: it serialises every
// append, since the registry is the streams' only writer and two entries
// for one agent must not race, and records each entry's position on the
// agent after the log holds it. It is nil when Deps.LogWriter is nil.
type logEntries struct {
	mu       sync.Mutex
	writer   LogWriter
	registry *registry.Registry
	logger   *slog.Logger
}

// requireLog answers 503 when the server has no log to write to.
func (s *server) requireLog(w http.ResponseWriter) bool {
	if s.entries == nil {
		writeError(w, http.StatusServiceUnavailable, codeLogUnavailable, "this server has no transparency log to write to")
		return false
	}
	return true
}

// writeLogEntryError answers a refused prepare or submission. The state
// refusals follow the lifecycle routes' codes; an agent that is live but
// not ACTIVE is agent_not_active, since every entry needs an activated
// agent.
func writeLogEntryError(w http.ResponseWriter, fqdn string, err error) {
	var te *registry.TransitionError
	switch {
	case errors.Is(err, registry.ErrNotFound):
		writeError(w, http.StatusNotFound, codeAgentNotFound, "no agent named "+fqdn)
	case errors.As(err, &te) && te.From.Terminal():
		writeError(w, http.StatusConflict, transitionCode(err), err.Error())
	case errors.Is(err, registry.ErrTransition):
		writeError(w, http.StatusConflict, codeAgentNotActive, err.Error())
	case errors.Is(err, registry.ErrLogPosition):
		writeError(w, http.StatusConflict, codeLogEntryConflict, err.Error())
	case errors.Is(err, registry.ErrKeyMismatch):
		writeError(w, http.StatusConflict, codePreviousKeyMismatch, err.Error())
	case errors.Is(err, registry.ErrSignatureInvalid):
		writeError(w, http.StatusBadRequest, codeSignatureInvalid, err.Error())
	case errors.Is(err, registry.ErrInvalidKey):
		writeError(w, http.StatusBadRequest, codeInvalidPublicKey, err.Error())
	case errors.Is(err, registry.ErrLogEntry):
		writeError(w, http.StatusBadRequest, codeLogEntryInvalid, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, codeInternal, "writing the log entry failed")
	}
}

// writePrepared answers a prepare route: the entry bytes as prepared,
// which the agent signs and resubmits unchanged, with the lr they belong
// to in the header dnsid-go reads.
func (s *server) writePrepared(w http.ResponseWriter, agent *registry.Agent, entry []byte) {
	lr, err := s.registry.LogRef(agent)
	if err != nil {
		writeError(w, http.StatusInternalServerError, codeInternal, "the agent's log reference cannot be built")
		return
	}
	w.Header().Set(logReferenceHeader, lr)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(entry)
}

// PrepareIssuance implements ServerInterface:
// POST /api/v1/agent/{fqdn}/tlog/issuance/prepare. The registry builds the
// agent's ISSUANCE entry with the entity signature in place; the agent
// countersigns it with its operational key and submits it through
// SubmitLogEvent. The agent must be ACTIVE with an empty stream. The
// idempotency key is required by the contract and not used: preparing
// twice gives two entries that differ only in their timestamp, of which
// the stream accepts one.
func (s *server) PrepareIssuance(w http.ResponseWriter, r *http.Request, fqdn FQDN, _ PrepareIssuanceParams) {
	if !s.requireLog(w) {
		return
	}
	agent, ok := s.lookupAgent(w, r, fqdn)
	if !ok {
		return
	}
	entry, err := s.registry.PrepareIssuance(agent)
	if err != nil {
		writeLogEntryError(w, fqdn, err)
		return
	}
	s.writePrepared(w, agent, entry)
}

// PrepareKeyRotation implements ServerInterface:
// POST /api/v1/agent/{fqdn}/tlog/key-rotation/prepare. The body names the
// current key by thumbprint and carries the new public key. The registry
// builds the KEY_ROTATION entry for the agent's stream, which the agent
// signs with both keys and submits through SubmitLogEvent. The agent must
// be ACTIVE with its ISSUANCE in the stream. A previous_key_id that is
// not the current key is 409 previous_key_mismatch. A key that is not a
// public Ed25519 or P-256 JWK, or is the current or the entity key, is
// 400 invalid_public_key.
func (s *server) PrepareKeyRotation(w http.ResponseWriter, r *http.Request, fqdn FQDN, _ PrepareKeyRotationParams) {
	if !s.requireLog(w) {
		return
	}
	var req PrepareKeyRotationJSONRequestBody
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, codeInvalidRequest, err.Error())
		return
	}
	if req.PreviousKeyID == "" || len(req.PublicKey) == 0 {
		writeError(w, http.StatusBadRequest, codeInvalidRequest, "previous_key_id and public_key are required")
		return
	}
	key, err := json.Marshal(req.PublicKey)
	if err != nil {
		writeError(w, http.StatusBadRequest, codeInvalidPublicKey, "public_key is not a JWK object")
		return
	}
	agent, ok := s.lookupAgent(w, r, fqdn)
	if !ok {
		return
	}
	entry, err := s.registry.PrepareKeyRotation(agent, req.PreviousKeyID, key)
	if err != nil {
		writeLogEntryError(w, fqdn, err)
		return
	}
	s.writePrepared(w, agent, entry)
}

// SubmitLogEvent implements ServerInterface:
// POST /api/v1/agent/{fqdn}/tlog/events. The body is the signed entry
// exactly as prepared, an ISSUANCE or a KEY_ROTATION, read as bytes since
// that is what the log stores and what the agent signed. After it is
// verified against the agent's key and the prepared content it is
// appended and its position recorded on the agent; a rotation also makes
// the new key current and republishes the record. The result is accepted
// with the index, the entry hash and the final event reference. The same
// bytes submitted again are accepted again with the same index, so a
// client whose first answer was lost can retry; different bytes for a
// stream that already has its entry are a conflict.
func (s *server) SubmitLogEvent(w http.ResponseWriter, r *http.Request, fqdn FQDN, _ SubmitLogEventParams) {
	if !s.requireLog(w) {
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxEntryBytes+1))
	switch {
	case err != nil:
		writeError(w, http.StatusBadRequest, codeInvalidRequest, "reading the body: "+err.Error())
		return
	case len(body) == 0:
		writeError(w, http.StatusBadRequest, codeInvalidRequest, "the body must be the signed entry")
		return
	case len(body) > maxEntryBytes:
		writeError(w, http.StatusBadRequest, codeInvalidRequest, fmt.Sprintf("an entry is at most %d bytes", maxEntryBytes))
		return
	}
	result, err := s.entries.submit(r.Context(), fqdn, body, actor(r))
	if err != nil {
		writeLogEntryError(w, fqdn, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

// entryType is the one member of an entry the dispatcher reads before the
// registry verifies the rest.
type entryType struct {
	Type registry.EventType `json:"type"`
}

// submit verifies, appends and records one agent-signed entry under the
// writer's lock, so a second submission for the same agent waits and then
// sees the stream as the first left it.
func (e *logEntries) submit(ctx context.Context, fqdn string, entry []byte, actor string) (*SubmissionResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	agent, _, err := e.registry.Lookup(ctx, fqdn)
	if err != nil {
		return nil, err
	}
	if agent.LogHead.Holds(entry) {
		return e.result(agent, agent.LogHead)
	}
	var typ entryType
	if err := json.Unmarshal(entry, &typ); err != nil {
		return nil, fmt.Errorf("registry: %w: the body is not a JSON object: %w", registry.ErrLogEntry, err)
	}
	var head registry.LogHead
	var record func(ctx context.Context, head registry.LogHead) (*registry.Agent, error)
	switch typ.Type {
	case registry.EventIssuance:
		head, err = e.registry.VerifyIssuance(ctx, agent, entry)
		record = func(ctx context.Context, head registry.LogHead) (*registry.Agent, error) {
			return e.registry.RecordLogEntry(ctx, agent.FQDN, head)
		}
	case registry.EventKeyRotation:
		var newKey []byte
		newKey, head, err = e.registry.VerifyKeyRotation(agent, entry)
		record = func(ctx context.Context, head registry.LogHead) (*registry.Agent, error) {
			return e.registry.RotateKey(ctx, agent.FQDN, newKey, head, actor)
		}
	default:
		err = fmt.Errorf("registry: %w: an agent submits an ISSUANCE or a KEY_ROTATION, not a %s", registry.ErrLogEntry, typ.Type)
	}
	if err != nil {
		return nil, err
	}
	if agent, err = e.append(ctx, agent, entry, head, record); err != nil {
		return nil, err
	}
	return e.result(agent, agent.LogHead)
}

// append writes the entry and has record note where it landed. A failure
// after the append is logged with the index, since the log holds the
// entry and the agent does not know it; the next submission of the same
// bytes is a conflict until an operator reconciles the two.
func (e *logEntries) append(ctx context.Context, agent *registry.Agent, entry []byte, head registry.LogHead, record func(context.Context, registry.LogHead) (*registry.Agent, error)) (*registry.Agent, error) {
	index, err := e.writer.Append(ctx, entry)
	if err != nil {
		return nil, fmt.Errorf("appending to the log: %w", err)
	}
	head.Index = index
	recorded, err := record(ctx, head)
	if err != nil {
		e.logger.ErrorContext(ctx, "log entry appended but its position could not be recorded on the agent",
			"agent", agent.FQDN, "index", index, "seq", head.Seq, "err", err)
		return nil, err
	}
	return recorded, nil
}

// result is the accepted submission result for the entry at head.
func (e *logEntries) result(agent *registry.Agent, head registry.LogHead) (*SubmissionResult, error) {
	lr, err := e.registry.LogEntryRef(agent, head.Index)
	if err != nil {
		return nil, err
	}
	kid, err := registry.Thumbprint(agent.OperationalKey.JWK)
	if err != nil {
		return nil, err
	}
	index := int64(head.Index)
	return &SubmissionResult{State: Accepted, EntryHash: head.EntryHash, Index: &index, KeyID: kid, Lr: lr}, nil
}

// Observe implements registry.Observer: a REVOCATION or RETIREMENT the
// registry has committed is written to the agent's stream as an entry
// signed by the entity key, chained to the ISSUANCE, so a relying party
// rebuilding the stream sees the identity end. It runs after the
// transition, on the request's goroutine, under the same lock as the
// agent-signed entries. An agent whose stream has no ISSUANCE gets no
// entry, since nothing can chain to it, and the status document still
// says what happened; any other failure is logged with the agent and the
// event, and the transition stands.
func (e *logEntries) Observe(ctx context.Context, agent *registry.Agent, event *registry.Event) {
	if event.Type != registry.EventRevocation && event.Type != registry.EventRetirement {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	entry, head, err := e.registry.LifecycleEntry(agent, event)
	switch {
	case errors.Is(err, registry.ErrLogPosition):
		e.logger.InfoContext(ctx, "no log entry for the transition: the agent's stream has no ISSUANCE", "agent", agent.FQDN, "event", event.Type)
		return
	case err != nil:
		e.logger.ErrorContext(ctx, "building the log entry failed; the transition stands", "agent", agent.FQDN, "event", event.Type, "err", err)
		return
	}
	record := func(ctx context.Context, head registry.LogHead) (*registry.Agent, error) {
		return e.registry.RecordLogEntry(ctx, agent.FQDN, head)
	}
	if _, err := e.append(ctx, agent, entry, head, record); err != nil {
		e.logger.ErrorContext(ctx, "writing the log entry failed; the transition stands", "agent", agent.FQDN, "event", event.Type, "err", err)
	}
}
