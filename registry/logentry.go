package registry

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/lestrrat-go/jwx/v3/jwk"
)

// The agent's lifecycle stream in the transparency log is a chain of
// dnsid.lifecycle entries in the C2SP DNSid profile, which dnsid-go's
// c2sptlog package encodes. Every entry names the stream and its position
// (seq); after the first, it also names the entry before it and the
// lifecycle state it leaves behind. The registry is the stream's only
// writer, so it keeps the chain's head on the agent and builds each next
// entry from it. An agent-signed entry (ISSUANCE, KEY_ROTATION) is
// prepared here, signed by the agent elsewhere and verified here before it
// is appended. A registry-signed entry (REVOCATION, RETIREMENT) is built
// and signed here with the entity key.

// LogHead is where an agent's lifecycle stream in the log ends: what the
// next entry chains from and what a resubmission is matched against. The
// zero value is an empty stream whose next entry is its ISSUANCE.
type LogHead struct {
	// Seq is how many entries the stream holds, which is the seq of the
	// next entry.
	Seq uint64
	// Index is the latest entry's index in the log.
	Index uint64
	// EventID is the latest entry's logical event id, the prev_event_id
	// of the next entry.
	EventID string
	// EntryHash is the hex SHA-256 of the latest entry's bytes, the
	// entry_hash a submission result reports.
	EntryHash string
}

// Holds reports whether entry is the latest entry of the stream, by its
// hash: a resubmission of accepted bytes.
func (h LogHead) Holds(entry []byte) bool {
	return h.Seq > 0 && h.EntryHash == EntryHash(entry)
}

// EntryHash is the hex SHA-256 of an entry's bytes, as a submission result
// reports it.
func EntryHash(entry []byte) string {
	sum := sha256.Sum256(entry)
	return hex.EncodeToString(sum[:])
}

// ErrLogEntry is matched when a submitted entry is not an entry this
// registry prepared for the agent: malformed, for another stream, with
// other content, or signed by another key. The error says which.
var ErrLogEntry = errors.New("log entry invalid")

// ErrLogPosition is matched when the stream is not where the operation
// needs it: an ISSUANCE for a stream that already has one, or any later
// entry for a stream that has none yet.
var ErrLogPosition = errors.New("log stream position conflict")

// lifecycleStateHash is the hash of the lifecycle state an entry leaves
// behind, as dnsid-go's c2sptlog computes it for prev_state_hash: SHA-256
// over a domain prefix and the JCS form of the four-member state object.
// The members are ASCII, so the standard encoder's output is the JCS
// form. The server's SDK test verifies a whole chain through dnsid-go's
// own verifier, which recomputes it.
func lifecycleStateHash(fqdn, status, entityThumb, operationalThumb string) string {
	state := struct {
		EntityThumb      string `json:"entity_thumb"`
		FQDN             string `json:"fqdn"`
		OperationalThumb string `json:"operational_thumb"`
		Status           string `json:"status"`
	}{entityThumb, fqdn, operationalThumb, status}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(state)
	h := sha256.New()
	h.Write([]byte("dnsid-c2sp-state-v1"))
	h.Write(bytes.TrimSuffix(buf.Bytes(), []byte("\n")))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

// stream is what every entry of an agent's stream is built with: the
// c2sptlog client bound to the agent's lr, the entity key as the log
// carries it and the thumbprints of the two keys.
type stream struct {
	client           *c2sptlog.Client
	entityKey        jwk.Key
	entityThumb      string
	operationalThumb string
}

func (r *Registry) stream(a *Agent) (*stream, error) {
	lr, err := r.LogRef(a)
	if err != nil {
		return nil, err
	}
	client, err := c2sptlog.New(lr)
	if err != nil {
		return nil, fmt.Errorf("registry: log client for %s: %w", a.FQDN, err)
	}
	entityJWK, err := r.EntityJWK()
	if err != nil {
		return nil, err
	}
	entityKey, err := parseJWKKey(entityJWK)
	if err != nil {
		return nil, fmt.Errorf("registry: entity key: %w", err)
	}
	entityThumb, err := r.EntityKeyID()
	if err != nil {
		return nil, err
	}
	operationalThumb, err := Thumbprint(a.OperationalKey.JWK)
	if err != nil {
		return nil, err
	}
	return &stream{client: client, entityKey: entityKey, entityThumb: entityThumb, operationalThumb: operationalThumb}, nil
}

// chain is the stream-chain metadata of the agent's next entry: it
// follows the head and leaves behind an ACTIVE agent with its current
// key, which is the only state an entry after the ISSUANCE can follow.
func (s *stream) chain(a *Agent) c2sptlog.Chain {
	return c2sptlog.Chain{
		Sequence:          a.LogHead.Seq,
		PreviousEventID:   a.LogHead.EventID,
		PreviousStateHash: lifecycleStateHash(a.FQDN, string(StateActive), s.entityThumb, s.operationalThumb),
	}
}

// parseJWKKey turns a public JWK as this package keeps it into the form
// dnsid-go's log events carry.
func parseJWKKey(members map[string]json.RawMessage) (jwk.Key, error) {
	raw, err := json.Marshal(members)
	if err != nil {
		return nil, err
	}
	key, err := jwk.ParseKey(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}
	return key, nil
}

// publishedJWKKey is the agent's key as the log carries it: the published
// form, with kid and alg.
func publishedJWKKey(raw []byte) (jwk.Key, error) {
	members, err := PublishedKey(raw)
	if err != nil {
		return nil, err
	}
	return parseJWKKey(members)
}

// signEntity returns the entity key's signature over the signed bytes of
// an entry, as the entry carries it.
func (r *Registry) signEntity(signed []byte) (string, error) {
	signer, _, err := r.entityKey()
	if err != nil {
		return "", err
	}
	sig, err := signer.Sign(rand.Reader, signed, crypto.Hash(0))
	if err != nil {
		return "", fmt.Errorf("registry: signing a log entry: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(sig), nil
}

// requireActive refuses an entry for an agent that is not ACTIVE.
func requireActive(a *Agent) error {
	if a.State != StateActive {
		return &TransitionError{FQDN: a.FQDN, From: a.State, To: StateActive}
	}
	return nil
}

// issuanceEvent is the agent's ISSUANCE event at ts, unsigned: the
// bilateral binding of the entity key and the agent's operational key to
// its name.
func (r *Registry) issuanceEvent(s *stream, a *Agent, ts time.Time) (dnsidlog.LogEvent, error) {
	operational, err := publishedJWKKey(a.OperationalKey.JWK)
	if err != nil {
		return dnsidlog.LogEvent{}, err
	}
	return dnsidlog.LogEvent{
		Type:                        dnsidlog.LogEventIssuance,
		Domain:                      a.FQDN,
		Timestamp:                   ts,
		GovernanceID:                r.entity(),
		InitialEntityPublicKey:      s.entityKey,
		InitialOperationalPublicKey: operational,
	}, nil
}

// PrepareIssuance returns the agent's ISSUANCE entry for the agent to
// countersign: the canonical envelope for its stream, timestamped now,
// carrying the entity key's signature. The agent adds its own through
// dnsid-go and submits the result to VerifyIssuance. The agent must be
// ACTIVE (ErrTransition otherwise) and its stream empty (ErrLogPosition
// otherwise): activation does not wait for the entry, the entry follows
// activation, as dnsid-go's client expects.
func (r *Registry) PrepareIssuance(a *Agent) ([]byte, error) {
	if err := requireActive(a); err != nil {
		return nil, err
	}
	if a.LogHead.Seq != 0 {
		return nil, fmt.Errorf("registry: agent %s: %w: the stream already has its ISSUANCE at index %d", a.FQDN, ErrLogPosition, a.LogHead.Index)
	}
	s, err := r.stream(a)
	if err != nil {
		return nil, err
	}
	event, err := r.issuanceEvent(s, a, r.now().Truncate(time.Second))
	if err != nil {
		return nil, err
	}
	signed, err := s.client.Canonical(event)
	if err != nil {
		return nil, fmt.Errorf("registry: preparing ISSUANCE for %s: %w", a.FQDN, err)
	}
	if event.InitialEntitySignature, err = r.signEntity(signed); err != nil {
		return nil, err
	}
	event.InitialEntityKid = s.entityThumb
	prepared, err := s.client.PrepareEvent(event)
	if err != nil {
		return nil, fmt.Errorf("registry: preparing ISSUANCE for %s: %w", a.FQDN, err)
	}
	entry, err := prepared.Bytes()
	if err != nil {
		return nil, fmt.Errorf("registry: preparing ISSUANCE for %s: %w", a.FQDN, err)
	}
	return entry, nil
}

// VerifyIssuance checks that entry is the agent's ISSUANCE as
// PrepareIssuance prepared it, now signed by both keys. The same stream,
// content and timestamp must be there, with the entity signature under
// the entity key and the countersignature under the agent's operational
// key, as dnsid-go verifies them. It returns the head the stream has
// after the entry is appended, with its Index still to be filled in.
// Anything else about the entry matches ErrLogEntry; the state and
// position rules are PrepareIssuance's.
func (r *Registry) VerifyIssuance(ctx context.Context, a *Agent, entry []byte) (LogHead, error) {
	if err := requireActive(a); err != nil {
		return LogHead{}, err
	}
	if a.LogHead.Seq != 0 {
		return LogHead{}, fmt.Errorf("registry: agent %s: %w: the stream already has its ISSUANCE at index %d", a.FQDN, ErrLogPosition, a.LogHead.Index)
	}
	s, err := r.stream(a)
	if err != nil {
		return LogHead{}, err
	}
	prepared, err := s.client.ParsePreparedEvent(entry)
	if err != nil {
		return LogHead{}, fmt.Errorf("registry: %w: %w", ErrLogEntry, err)
	}
	event, err := prepared.Event()
	if err != nil {
		return LogHead{}, fmt.Errorf("registry: %w: %w", ErrLogEntry, err)
	}
	if event.Type != dnsidlog.LogEventIssuance {
		return LogHead{}, fmt.Errorf("registry: %w: the entry is a %s, want ISSUANCE", ErrLogEntry, event.Type)
	}
	expected, err := r.issuanceEvent(s, a, event.Timestamp)
	if err != nil {
		return LogHead{}, err
	}
	want, err := s.client.Canonical(expected)
	if err != nil {
		return LogHead{}, fmt.Errorf("registry: rebuilding ISSUANCE for %s: %w", a.FQDN, err)
	}
	if !bytes.Equal(want, prepared.SignedBytes()) {
		return LogHead{}, fmt.Errorf("registry: %w: the entry is not the ISSUANCE prepared for %s", ErrLogEntry, a.FQDN)
	}
	// The signed bytes are the ones prepared here, so the keys they embed
	// are the entity key and the agent's key; dnsid-go verifies both
	// signatures under them and refuses an incomplete set.
	canonical, err := s.client.PreparedEntryBytes(ctx, prepared)
	if err != nil {
		return LogHead{}, fmt.Errorf("registry: %w: %w", ErrSignatureInvalid, err)
	}
	if !bytes.Equal(canonical, entry) {
		return LogHead{}, fmt.Errorf("registry: %w: the entry is not in canonical form", ErrLogEntry)
	}
	return LogHead{Seq: 1, EventID: c2sptlog.EventID(prepared.SignedBytes()), EntryHash: EntryHash(entry)}, nil
}

// RecordLogEntry moves the agent's stream head to head, after the entry
// it describes has been appended to the log. head must follow the stored
// head (ErrLogPosition otherwise), so a stale caller cannot move it back
// or skip ahead. An unknown name matches ErrNotFound.
func (r *Registry) RecordLogEntry(ctx context.Context, fqdn string, head LogHead) (*Agent, error) {
	fqdn, err := NormalizeFQDN(fqdn)
	if err != nil {
		return nil, fmt.Errorf("registry: agent %q: %w", fqdn, ErrNotFound)
	}
	now := r.now()
	var agent *Agent
	err = r.store().InTransaction(ctx, func(tx Tx) error {
		agent, err = tx.Agent(ctx, fqdn)
		if err != nil {
			return err
		}
		if head.Seq != agent.LogHead.Seq+1 {
			return fmt.Errorf("registry: agent %s: %w: recording seq %d after seq %d", fqdn, ErrLogPosition, head.Seq, agent.LogHead.Seq)
		}
		agent.LogHead = head
		agent.UpdatedAt = now
		return tx.UpdateAgent(ctx, agent)
	})
	if err != nil {
		return nil, err
	}
	return agent, nil
}

// LifecycleEntry is the registry-signed entry of a REVOCATION or
// RETIREMENT the agent has gone through. It carries the event's type,
// reason and time for the agent's stream, chained to the stream's head
// and signed by the entity key. The profile has the accountable entity
// sign the events it authorises. It returns the entry and the head the
// stream has after it is appended, with Index to be filled in. An event
// of any other type is a programming error. A stream with no ISSUANCE yet
// matches ErrLogPosition, since nothing can chain to it and a verifier
// does not see the entry anyway.
func (r *Registry) LifecycleEntry(a *Agent, e *Event) ([]byte, LogHead, error) {
	var typ dnsidlog.LogEventType
	switch e.Type {
	case EventRevocation:
		typ = dnsidlog.LogEventRevocation
	case EventRetirement:
		typ = dnsidlog.LogEventRetirement
	default:
		return nil, LogHead{}, fmt.Errorf("registry: agent %s: a %s is not a registry-signed log entry", a.FQDN, e.Type)
	}
	if a.LogHead.Seq == 0 {
		return nil, LogHead{}, fmt.Errorf("registry: agent %s: %w: the stream has no ISSUANCE to chain a %s to", a.FQDN, ErrLogPosition, e.Type)
	}
	s, err := r.stream(a)
	if err != nil {
		return nil, LogHead{}, err
	}
	event := dnsidlog.LogEvent{Type: typ, Domain: a.FQDN, Timestamp: e.At.Truncate(time.Second), Reason: string(e.Reason)}
	chain := s.chain(a)
	signed, err := s.client.CanonicalWithChain(event, chain)
	if err != nil {
		return nil, LogHead{}, fmt.Errorf("registry: building the %s entry for %s: %w", e.Type, a.FQDN, err)
	}
	if event.InitialEntitySignature, err = r.signEntity(signed); err != nil {
		return nil, LogHead{}, err
	}
	event.InitialEntityKid = s.entityThumb
	entry, err := s.client.EntryBytesWithChain(event, chain)
	if err != nil {
		return nil, LogHead{}, fmt.Errorf("registry: building the %s entry for %s: %w", e.Type, a.FQDN, err)
	}
	return entry, LogHead{Seq: a.LogHead.Seq + 1, EventID: c2sptlog.EventID(signed), EntryHash: EntryHash(entry)}, nil
}

// ErrKeyMismatch is matched when a rotation names a previous key that is
// not the agent's current key.
var ErrKeyMismatch = errors.New("previous key is not the current key")

// rotationEvent is the agent's KEY_ROTATION to newKey at ts, unsigned:
// the current key's thumbprint, the new key's, and the new key itself in
// its published form.
func (r *Registry) rotationEvent(s *stream, a *Agent, newKey []byte, ts time.Time) (dnsidlog.LogEvent, []byte, error) {
	published, err := PublishedKey(newKey)
	if err != nil {
		return dnsidlog.LogEvent{}, nil, err
	}
	raw, err := json.Marshal(published)
	if err != nil {
		return dnsidlog.LogEvent{}, nil, fmt.Errorf("registry: encoding the new key: %w", err)
	}
	key, err := parseJWKKey(published)
	if err != nil {
		return dnsidlog.LogEvent{}, nil, err
	}
	newThumb, err := Thumbprint(raw)
	if err != nil {
		return dnsidlog.LogEvent{}, nil, err
	}
	switch newThumb {
	case s.operationalThumb:
		return dnsidlog.LogEvent{}, nil, fmt.Errorf("registry: %w: the new key is the current key", ErrInvalidKey)
	case s.entityThumb:
		return dnsidlog.LogEvent{}, nil, fmt.Errorf("registry: %w: the new key is the entity key", ErrInvalidKey)
	}
	return dnsidlog.LogEvent{
		Type:                          dnsidlog.LogEventKeyRotation,
		Domain:                        a.FQDN,
		Timestamp:                     ts,
		PreviousOperationalThumbprint: s.operationalThumb,
		NewOperationalThumbprint:      newThumb,
		NewOperationalPublicKey:       key,
	}, raw, nil
}

// rotationStream is the stream of an agent about to rotate: ACTIVE, with
// an ISSUANCE to chain the rotation to.
func (r *Registry) rotationStream(a *Agent) (*stream, error) {
	if err := requireActive(a); err != nil {
		return nil, err
	}
	if a.LogHead.Seq == 0 {
		return nil, fmt.Errorf("registry: agent %s: %w: the stream has no ISSUANCE to chain a KEY_ROTATION to", a.FQDN, ErrLogPosition)
	}
	return r.stream(a)
}

// PrepareKeyRotation returns the agent's KEY_ROTATION entry for the agent
// to sign with both keys. The entry is for its stream, chained to the
// stream's head, timestamped now, naming the current key by thumbprint
// and carrying the new key. previousKeyID must be the current key's
// thumbprint (ErrKeyMismatch otherwise). The new key must be a public
// Ed25519 or P-256 JWK that is neither the current key nor the entity key
// (ErrInvalidKey). The agent must be ACTIVE (ErrTransition) with an
// ISSUANCE in its stream (ErrLogPosition). The registry signs nothing: the
// profile has the outgoing key authorise the rotation and the incoming
// key prove itself.
func (r *Registry) PrepareKeyRotation(a *Agent, previousKeyID string, newKey []byte) ([]byte, error) {
	s, err := r.rotationStream(a)
	if err != nil {
		return nil, err
	}
	if previousKeyID != s.operationalThumb {
		return nil, fmt.Errorf("registry: agent %s: %w: previous_key_id %q, the current key is %q", a.FQDN, ErrKeyMismatch, previousKeyID, s.operationalThumb)
	}
	event, _, err := r.rotationEvent(s, a, newKey, r.now().Truncate(time.Second))
	if err != nil {
		return nil, err
	}
	prepared, err := s.client.PrepareEventWithChain(event, s.chain(a))
	if err != nil {
		return nil, fmt.Errorf("registry: preparing KEY_ROTATION for %s: %w", a.FQDN, err)
	}
	entry, err := prepared.Bytes()
	if err != nil {
		return nil, fmt.Errorf("registry: preparing KEY_ROTATION for %s: %w", a.FQDN, err)
	}
	return entry, nil
}

// VerifyKeyRotation checks that entry is a KEY_ROTATION as
// PrepareKeyRotation prepares one for the agent as it now is, signed by
// the current key and by the new key the entry carries. The stream,
// chain, timestamp and keys must be the same, so a rotation prepared
// against an older head is refused. It returns the new key as the agent
// keeps it and the head the stream has after the entry is appended, with
// Index to be filled in. Anything else about the entry matches
// ErrLogEntry, a signature that does not verify ErrSignatureInvalid; the
// state and position rules are PrepareKeyRotation's.
func (r *Registry) VerifyKeyRotation(a *Agent, entry []byte) (newKey []byte, head LogHead, err error) {
	s, err := r.rotationStream(a)
	if err != nil {
		return nil, LogHead{}, err
	}
	prepared, err := s.client.ParsePreparedEvent(entry)
	if err != nil {
		return nil, LogHead{}, fmt.Errorf("registry: %w: %w", ErrLogEntry, err)
	}
	// LogEventFromEntry requires the complete signature set and that each
	// signature's kid is the embedded key's.
	event, err := c2sptlog.LogEventFromEntry(entry)
	if err != nil {
		return nil, LogHead{}, fmt.Errorf("registry: %w: %w", ErrLogEntry, err)
	}
	if event.Type != dnsidlog.LogEventKeyRotation {
		return nil, LogHead{}, fmt.Errorf("registry: %w: the entry is a %s, want KEY_ROTATION", ErrLogEntry, event.Type)
	}
	// A rotation prepared at another position of the stream, such as one
	// already applied, is refused before its key is looked at.
	var position struct {
		Seq       uint64 `json:"seq"`
		PrevEvent string `json:"prev_event_id"`
	}
	if err := json.Unmarshal(entry, &position); err != nil || position.Seq != a.LogHead.Seq || position.PrevEvent != a.LogHead.EventID {
		return nil, LogHead{}, fmt.Errorf("registry: %w: the entry is at seq %d after %q, the stream of %s is at seq %d after %q", ErrLogEntry, position.Seq, position.PrevEvent, a.FQDN, a.LogHead.Seq, a.LogHead.EventID)
	}
	submitted, err := json.Marshal(event.NewOperationalPublicKey)
	if err != nil {
		return nil, LogHead{}, fmt.Errorf("registry: %w: new_ku: %w", ErrLogEntry, err)
	}
	expected, newKey, err := r.rotationEvent(s, a, submitted, event.Timestamp)
	if err != nil {
		return nil, LogHead{}, err
	}
	want, err := s.client.CanonicalWithChain(expected, s.chain(a))
	if err != nil {
		return nil, LogHead{}, fmt.Errorf("registry: rebuilding KEY_ROTATION for %s: %w", a.FQDN, err)
	}
	signed := prepared.SignedBytes()
	if !bytes.Equal(want, signed) {
		return nil, LogHead{}, fmt.Errorf("registry: %w: the entry is not the KEY_ROTATION prepared for %s at its stream's head", ErrLogEntry, a.FQDN)
	}
	if event.PreviousOperationalKid != s.operationalThumb {
		return nil, LogHead{}, fmt.Errorf("registry: %w: prev_op is by %q, want the current key %q", ErrSignatureInvalid, event.PreviousOperationalKid, s.operationalThumb)
	}
	if err := verifyEntrySignature(a.OperationalKey.JWK, signed, event.PreviousOperationalSignature); err != nil {
		return nil, LogHead{}, fmt.Errorf("registry: prev_op: %w", err)
	}
	if err := verifyEntrySignature(newKey, signed, event.NewOperationalSignature); err != nil {
		return nil, LogHead{}, fmt.Errorf("registry: new_op: %w", err)
	}
	return newKey, LogHead{Seq: a.LogHead.Seq + 1, EventID: c2sptlog.EventID(signed), EntryHash: EntryHash(entry)}, nil
}

// verifyEntrySignature checks an entry's unpadded base64url signature
// over the signed bytes under a public JWK.
func verifyEntrySignature(jwk, signed []byte, signature string) error {
	sig, err := base64.RawURLEncoding.DecodeString(signature)
	if err != nil {
		return fmt.Errorf("%w: the signature is not base64url: %w", ErrSignatureInvalid, err)
	}
	return VerifySignature(jwk, signed, sig)
}
