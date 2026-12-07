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

package registry

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/lestrrat-go/jwx/v3/jwk"

	dnsidcrypto "github.com/dnsid-ai/server/crypto"
)

// ErrInvalidEntry reports a submitted entry the registry cannot take:
// not a c2sp-tlog envelope for the agent's stream, of a type it does not
// take, not in canonical form, timestamped after the registry's clock or
// before its predecessor, or carrying a new key it refuses. The error
// wraps the reason.
var ErrInvalidEntry = errors.New("registry: invalid entry")

// ErrPreparationMismatch reports a submitted entry whose fields are not
// this agent's (its domain, the entity as gi, the entity key or the
// registered key), or that differs from the entry already submitted.
var ErrPreparationMismatch = errors.New("registry: the entry is not this agent's")

// ErrSignatureInvalid reports a submitted entry whose signatures do not
// verify against the keys it names, or that lacks one its type requires.
// The error wraps the reason.
var ErrSignatureInvalid = errors.New("registry: the entry's signatures do not verify")

// ErrIssuanceLogged reports an agent whose ISSUANCE is in the log, so its
// stream has a head and the ISSUANCE is not prepared again.
var ErrIssuanceLogged = errors.New("registry: the agent's ISSUANCE is in the log")

// SubmissionState is where a submitted entry is.
type SubmissionState string

const (
	// SubmissionQueued is an entry journaled and not yet in the log.
	SubmissionQueued SubmissionState = "queued"
	// SubmissionLogged is an entry in the log.
	SubmissionLogged SubmissionState = "logged"
)

// Submission is Submit's answer: the entry's hash, and once it is in the
// log its index and final event reference, <lr>@<index>. KeyID is the
// new key's kid for a logged KEY_ROTATION, and "" otherwise.
type Submission struct {
	State     SubmissionState
	EntryHash string
	Index     uint64
	LogRef    string
	KeyID     string
}

// PreparedIssuance builds and entity-signs the agent's ISSUANCE entry,
// timestamped at its registration, for the agent to countersign, while its
// stream has no head; the same agent always gets the same bytes, and it
// writes nothing. It returns Get's errors, ErrIssuanceLogged once the
// stream has a head, and the signer's.
func (r *Registry) PreparedIssuance(ctx context.Context, fqdn string) ([]byte, error) {
	agent, err := r.Get(ctx, fqdn)
	if err != nil {
		return nil, err
	}
	if agent.Head != nil {
		return nil, fmt.Errorf("%w: %s", ErrIssuanceLogged, agent.FQDN)
	}
	return r.prepareIssuance(ctx, agent, agent.CreatedAt)
}

// prepareIssuance builds and entity-signs the agent's ISSUANCE at whole-second precision.
// SDK preparation failures wrap ErrInvalidOperationalKey; a valid JWK's metadata can make the entry too large.
func (r *Registry) prepareIssuance(ctx context.Context, agent *Agent, at time.Time) ([]byte, error) {
	client, err := c2sptlog.New(r.streamReference(agent).String())
	if err != nil {
		return nil, fmt.Errorf("registry: log reference of %s: %w", agent.FQDN, err)
	}
	operational, err := jwk.ParseKey(agent.OperationalKey.raw)
	if err != nil {
		return nil, fmt.Errorf("registry: operational key of %s: %w", agent.FQDN, err)
	}
	entity, err := newEntityKeyProvider(r.signer)
	if err != nil {
		return nil, err
	}
	event := dnsidlog.LogEvent{
		Type:                        dnsidlog.LogEventIssuance,
		Domain:                      agent.FQDN,
		Timestamp:                   at.UTC().Truncate(time.Second),
		GovernanceID:                r.entity,
		InitialOperationalPublicKey: operational,
		InitialEntityPublicKey:      entity.key,
	}
	prepared, err := client.PrepareEvent(event)
	if err != nil {
		return nil, fmt.Errorf("%w: the ISSUANCE entry of %s cannot carry it: %w", ErrInvalidOperationalKey, agent.FQDN, err)
	}
	if prepared, err = client.SignPreparedEvent(ctx, prepared, c2sptlog.SignerEntity, entity); err != nil {
		return nil, fmt.Errorf("registry: signing the ISSUANCE entry of %s: %w", agent.FQDN, err)
	}
	raw, err := prepared.Bytes()
	if err != nil {
		return nil, fmt.Errorf("registry: encoding the ISSUANCE entry of %s: %w", agent.FQDN, err)
	}
	return raw, nil
}

// Submit takes an entry the agent signed for its stream, checks it and
// journals it; from then on it counts as submitted, and Run appends it
// (ADR 0001, ADR 0008). An ISSUANCE the agent countersigned moves it to
// ACTIVE once it is in the log, and a KEY_ROTATION signed with the
// agent's current key and its new one makes the new key current then.
// Any entry that is not a KEY_ROTATION is checked as an ISSUANCE. Submit
// returns SubmissionQueued with the entry's hash until the entry is
// in the log, then SubmissionLogged with its index and final reference;
// the same bytes sent again answer whichever holds, until a later entry
// is the agent's head.
//
// For either type it returns ErrInvalidDomain, ErrAgentNotFound,
// ErrStreamMoved for an entry whose lr names another stream than the
// agent's, and the journal's or the store's error. For an ISSUANCE it also returns
// ErrEntryBusy when ctx ends while it waits for another call on the
// agent, ErrLogUnavailable when an accepted ISSUANCE cannot be read
// back, a *TransitionError for an agent that left PROVISIONING other than
// through this entry, or whose head has moved past it, and
// ErrInvalidEntry, ErrPreparationMismatch and ErrSignatureInvalid for the
// entry. For a KEY_ROTATION it also returns ErrEntryBusy when ctx ends
// while it waits for another call on the agent, ErrInvalidEntry for an
// entry that does not parse for the agent's stream, is timestamped after
// the registry's clock or before the entry it follows, is not in
// canonical form, or whose new key is refused, is the current key or the
// entity key, ErrPreparationMismatch for another agent's entry, a
// *TransitionError for an agent that is not ACTIVE once its queue is
// counted, ErrStaleKey when the key it replaces is not the current one,
// ErrStaleChain when it does not follow the last entry submitted, and
// ErrSignatureInvalid for a missing or failing signature.
func (r *Registry) Submit(ctx context.Context, fqdn string, entry []byte) (*Submission, error) {
	name, err := dnsid.NormalizeFQDN(fqdn)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidDomain, err)
	}
	var typed struct {
		Type dnsidlog.LogEventType `json:"type"`
	}
	if json.Unmarshal(entry, &typed) != nil || typed.Type != dnsidlog.LogEventKeyRotation {
		return r.activate(ctx, name, entry)
	}
	return r.rotate(ctx, name, entry)
}

// errNotSubmitted is activateEntry's answer without the claim for an
// ISSUANCE not submitted yet.
var errNotSubmitted = errors.New("registry: the ISSUANCE is not submitted")

// activate submits an ISSUANCE: bytes already submitted are answered
// without the claim, and a first submission waits for it.
func (r *Registry) activate(ctx context.Context, name string, entry []byte) (*Submission, error) {
	result, err := r.activateEntry(ctx, name, entry, false)
	if !errors.Is(err, errNotSubmitted) {
		return result, err
	}
	if err := r.claimWait(ctx, name); err != nil {
		return nil, err
	}
	result, err = r.activateEntry(ctx, name, entry, true)
	r.release(name)
	if errors.Is(err, errNotSubmitted) {
		// Another call finished the ISSUANCE while this one waited; its log
		// read runs without the claim.
		result, err = r.activateEntry(ctx, name, entry, false)
		if errors.Is(err, errNotSubmitted) {
			return nil, fmt.Errorf("%w: %s was registered again", ErrPreparationMismatch, name)
		}
		return result, err
	}
	if err == nil && result.State == SubmissionQueued {
		select {
		case r.acknowledged <- name:
		default:
			// The resume pending process resumes it.
		}
	}
	return result, err
}

// activateEntry answers bytes already submitted, and with the claim checks
// and journals a first submission at sequence 0. It is errNotSubmitted
// without the claim for anything else, and with it for an agent with a
// head, so the log is never read under the claim.
func (r *Registry) activateEntry(ctx context.Context, name string, entry []byte, claimed bool) (*Submission, error) {
	queue, err := r.journal.Pending(ctx, name)
	if err != nil {
		return nil, err
	}
	agent, err := r.store.GetAgent(ctx, name)
	if err != nil {
		return nil, err
	}
	if err := checkStream(agent, entry); err != nil {
		return nil, err
	}
	if claimed && agent.Head != nil {
		return nil, errNotSubmitted
	}
	if result, ok, err := r.submitted(ctx, agent, queue, entry); ok || err != nil {
		return result, err
	}
	if !claimed {
		return nil, errNotSubmitted
	}
	if agent.State != dnsidlog.AgentStateProvisioning {
		return nil, &TransitionError{From: agent.State, To: dnsidlog.AgentStateActive}
	}
	if err := r.checkCountersigned(ctx, agent, entry); err != nil {
		return nil, err
	}
	if err := r.journalEntry(ctx, name, 0, dnsidlog.LogEventIssuance, entry, r.logSize.Load()); err != nil {
		return nil, err
	}
	return &Submission{State: SubmissionQueued, EntryHash: dnsidcrypto.EntryHash(entry)}, nil
}

// submitted answers entry when the agent's ISSUANCE was submitted
// already, with ok true: from the log once the agent has a head, and from
// the agent's own rows while its ISSUANCE is journaled. The queue is read
// before the agent, since a row leaves only after the store holds its
// finish, so it can hold a previous registration's rows, which are left
// out. ok is false for an ISSUANCE not submitted yet.
func (r *Registry) submitted(ctx context.Context, agent *Agent, queue []*PendingEntry, entry []byte) (result *Submission, ok bool, err error) {
	if agent.Head != nil {
		index, err := r.loggedIssuance(ctx, agent, entry)
		if err != nil {
			return nil, true, err
		}
		ref := string(r.streamReference(agent).FinalEventRef(index))
		return &Submission{State: SubmissionLogged, EntryHash: dnsidcrypto.EntryHash(entry), Index: index, LogRef: ref}, true, nil
	}
	for _, e := range ownRows(agent, queue) {
		if e.Type != dnsidlog.LogEventIssuance {
			continue
		}
		if !bytes.Equal(e.Entry, entry) {
			return nil, true, fmt.Errorf("%w: the entry submitted for %s has another hash", ErrPreparationMismatch, agent.FQDN)
		}
		return &Submission{State: SubmissionQueued, EntryHash: dnsidcrypto.EntryHash(entry)}, true, nil
	}
	return nil, false, nil
}

// loggedIssuance returns the log index of the agent's ISSUANCE when the
// log holds entry's exact bytes, typed ISSUANCE, at the head's index. An
// agent whose head has moved past its ISSUANCE answers a *TransitionError
// without reading the log. It returns ErrLogUnavailable, or
// ErrPreparationMismatch for other bytes.
func (r *Registry) loggedIssuance(ctx context.Context, agent *Agent, entry []byte) (uint64, error) {
	if agent.Head.Sequence != 0 {
		return 0, &TransitionError{From: agent.State, To: dnsidlog.AgentStateActive}
	}
	logged, err := r.tlog.Find(ctx, "", agent.Head.Index, 1)
	if err != nil {
		return 0, fmt.Errorf("%w: reading the ISSUANCE of %s: %w", ErrLogUnavailable, agent.FQDN, err)
	}
	if len(logged) != 1 || logged[0].Index != agent.Head.Index {
		return 0, fmt.Errorf("%w: the ISSUANCE of %s is not readable at index %d", ErrLogUnavailable, agent.FQDN, agent.Head.Index)
	}
	if !bytes.Equal(logged[0].Entry, entry) {
		return 0, fmt.Errorf("%w: the entry submitted for %s is not its accepted ISSUANCE", ErrPreparationMismatch, agent.FQDN)
	}
	var typed struct {
		Type dnsidlog.LogEventType `json:"type"`
	}
	if err := json.Unmarshal(logged[0].Entry, &typed); err != nil || typed.Type != dnsidlog.LogEventIssuance {
		return 0, fmt.Errorf("%w: the entry at the head of %s is not an ISSUANCE", ErrPreparationMismatch, agent.FQDN)
	}
	return agent.Head.Index, nil
}

// checkCountersigned checks a submitted ISSUANCE by itself, not against
// a stored copy: its fields are this agent's, its ts is not after the
// registry's clock, and both signatures verify; the parse refuses bytes
// that are not canonical JCS. An ISSUANCE starts its stream, so no earlier
// ts exists to regress from.
func (r *Registry) checkCountersigned(ctx context.Context, agent *Agent, entry []byte) error {
	client, err := c2sptlog.New(r.streamReference(agent).String())
	if err != nil {
		return fmt.Errorf("registry: log reference of %s: %w", agent.FQDN, err)
	}
	submitted, err := client.ParsePreparedEvent(entry)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidEntry, err)
	}
	event, err := submitted.Event()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidEntry, err)
	}
	if event.Type != dnsidlog.LogEventIssuance {
		return fmt.Errorf("%w: a %s entry; only an ISSUANCE entry activates an agent", ErrInvalidEntry, event.Type)
	}
	switch {
	case event.Domain != agent.FQDN:
		return fmt.Errorf("%w: the entry names %s, not %s", ErrPreparationMismatch, event.Domain, agent.FQDN)
	case event.GovernanceID != r.entity:
		return fmt.Errorf("%w: the entry's gi is %s, not %s", ErrPreparationMismatch, event.GovernanceID, r.entity)
	case event.InitialEntityThumbprint != r.signer.PublicJWK().thumbprint():
		return fmt.Errorf("%w: the entry's ek is not this registry's entity key", ErrPreparationMismatch)
	case event.InitialOperationalThumbprint != agent.OperationalKey.thumbprint():
		return fmt.Errorf("%w: the entry's ku is not the key %s registered", ErrPreparationMismatch, agent.FQDN)
	case event.Timestamp.After(r.now()):
		return fmt.Errorf("%w: the entry is timestamped %s, after the registry's clock", ErrInvalidEntry, event.Timestamp.UTC().Format(time.RFC3339))
	}
	if _, err := client.PreparedEntryBytes(ctx, submitted); err != nil {
		return fmt.Errorf("%w: %w", ErrSignatureInvalid, err)
	}
	return nil
}

// errEntityKeyFixed is the answer to a key operation the entity signer
// does not offer: it holds one key and rotates nothing.
var errEntityKeyFixed = errors.New("registry: the entity signer holds one fixed key")

// entityKeyProvider presents an EntitySigner as the dnsid.KeyProvider
// dnsid-go signs a prepared event with: one active key, the entity's,
// and no rotation.
type entityKeyProvider struct {
	signer EntitySigner
	key    jwk.Key
	kid    string
}

func newEntityKeyProvider(signer EntitySigner) (*entityKeyProvider, error) {
	public := signer.PublicJWK()
	key, err := jwk.ParseKey(public.raw)
	if err != nil {
		return nil, fmt.Errorf("registry: entity key: %w", err)
	}
	return &entityKeyProvider{signer: signer, key: key, kid: public.KID()}, nil
}

func (p *entityKeyProvider) JWK(kid ...string) jwk.Key {
	if len(kid) > 0 && kid[0] != p.kid {
		return nil
	}
	return p.key
}

func (p *entityKeyProvider) ListKeyIds() []string { return []string{p.kid} }

func (p *entityKeyProvider) Sign(payload []byte) (*dnsid.KeySignature, error) {
	sig, err := p.signer.Sign(payload)
	if err != nil {
		return nil, err
	}
	if len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("registry: %d-byte entity signature, want %d", len(sig), ed25519.SignatureSize)
	}
	return &dnsid.KeySignature{Kid: p.kid, Alg: dnsid.JoseAlgEdDSA, Signature: sig}, nil
}

func (p *entityKeyProvider) SignKey(kid string, payload []byte) (*dnsid.KeySignature, error) {
	if kid != p.kid {
		return nil, fmt.Errorf("registry: the entity signer holds no key %q", kid)
	}
	return p.Sign(payload)
}

func (*entityKeyProvider) GenerateKey(dnsid.JoseAlg) (string, error) { return "", errEntityKeyFixed }
func (*entityKeyProvider) Activate(string) error                     { return errEntityKeyFixed }
func (*entityKeyProvider) Supersede(string) error                    { return errEntityKeyFixed }
func (*entityKeyProvider) Purge(string) error                        { return errEntityKeyFixed }
