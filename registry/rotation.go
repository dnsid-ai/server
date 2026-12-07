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
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/lestrrat-go/jwx/v3/jwk"

	dnsidcrypto "github.com/dnsid-ai/server/crypto"
)

// ErrStaleKey reports a key rotation that names, as the key it replaces,
// a key other than the agent's current operational key.
var ErrStaleKey = errors.New("registry: the previous key is not the agent's current operational key")

// PrepareKeyRotation builds the KEY_ROTATION entry that replaces the
// agent's operational key with key, for the agent to sign with both keys,
// and writes nothing. The entry names the current key by its thumbprint
// and chains to the last entry of the agent's queue, or to its head when
// the queue is empty; previousKeyID is the current key's RFC 7638
// thumbprint or its kid. It returns ErrInvalidDomain, ErrAgentNotFound, a
// *TransitionError for an agent that is not ACTIVE once its queue is
// counted, ErrStaleKey, ErrInvalidOperationalKey for the current key, the
// entity key or a key that cannot be included in a valid entry (for example,
// its metadata makes the entry too large), and the journal's or the store's error.
func (r *Registry) PrepareKeyRotation(ctx context.Context, fqdn, previousKeyID string, key OperationalKey) ([]byte, error) {
	name, err := dnsid.NormalizeFQDN(fqdn)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidDomain, err)
	}
	queue, err := r.journal.Pending(ctx, name)
	if err != nil {
		return nil, err
	}
	stored, err := r.store.GetAgent(ctx, name)
	if err != nil {
		return nil, err
	}
	queue = ownRows(stored, queue)
	agent, err := project(stored, queue)
	if err != nil {
		return nil, err
	}
	if state := submittedState(agent, queue); state != dnsidlog.AgentStateActive {
		return nil, &TransitionError{From: state, To: dnsidlog.AgentStateActive}
	}
	current := agent.OperationalKey
	if previousKeyID != current.thumbprint() && previousKeyID != current.KID() {
		return nil, fmt.Errorf("%w; that is the key the ku document serves, or the new key of a rotation still pending", ErrStaleKey)
	}
	switch key.thumbprint() {
	case current.thumbprint():
		return nil, fmt.Errorf("%w: the new key is the current operational key of %s", ErrInvalidOperationalKey, name)
	case r.signer.PublicJWK().thumbprint():
		return nil, fmt.Errorf("%w: the new key is the entity key", ErrInvalidOperationalKey)
	}
	newKey, err := jwk.ParseKey(key.raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidOperationalKey, err)
	}
	tail, _, err := r.queueTail(agent, queue)
	if err != nil {
		return nil, err
	}
	prepared, _, err := r.chainSuccessor(agent, tail, dnsidlog.LogEvent{
		Type:                          dnsidlog.LogEventKeyRotation,
		Domain:                        agent.FQDN,
		Timestamp:                     r.stamp(),
		PreviousOperationalThumbprint: current.thumbprint(),
		NewOperationalThumbprint:      key.thumbprint(),
		NewOperationalPublicKey:       newKey,
	})
	if errors.Is(err, errUnprepared) {
		return nil, fmt.Errorf("%w: %w", ErrInvalidOperationalKey, err)
	}
	if err != nil {
		return nil, err
	}
	raw, err := prepared.Bytes()
	if err != nil {
		return nil, fmt.Errorf("registry: encoding the KEY_ROTATION entry of %s: %w", name, err)
	}
	return raw, nil
}

// submittedState is the state of agent, projected through queue, counting
// a journaled ISSUANCE as submitted (ADR 0008): ACTIVE for a PROVISIONING
// agent whose ISSUANCE is queued.
func submittedState(agent *Agent, queue []*PendingEntry) dnsidlog.AgentState {
	if agent.State == dnsidlog.AgentStateProvisioning && slices.ContainsFunc(queue, func(e *PendingEntry) bool { return e.Type == dnsidlog.LogEventIssuance }) {
		return dnsidlog.AgentStateActive
	}
	return agent.State
}

// ErrStaleChain reports a KEY_ROTATION that does not take the next place
// in the agent's stream: its seq, prev_event_id or prev_state_hash is not
// the one after the last entry submitted for the agent. A rotation already
// in the log gets it too, so the caller reads the head before preparing again.
var ErrStaleChain = errors.New("registry: the rotation does not take the next place in the agent's stream")

// rotate journals a KEY_ROTATION under the claim, waiting for a call
// that holds the agent, and hands it to Run as activate does; the new key
// becomes current when the entry is finished in the log.
func (r *Registry) rotate(ctx context.Context, name string, entry []byte) (*Submission, error) {
	if err := r.claimWait(ctx, name); err != nil {
		return nil, err
	}
	result, err := r.rotateClaimed(ctx, name, entry)
	r.release(name)
	if err == nil && result.State == SubmissionQueued {
		select {
		case r.acknowledged <- name:
		default:
			// The resume pending process resumes it.
		}
	}
	return result, err
}

// rotateClaimed answers bytes already submitted from the queue or from
// the head, and otherwise checks the entry against the agent projected
// through its queue and journals it at the next sequence. Nothing reads
// the log before the journal write.
func (r *Registry) rotateClaimed(ctx context.Context, name string, entry []byte) (*Submission, error) {
	queue, err := r.journal.Pending(ctx, name)
	if err != nil {
		return nil, err
	}
	stored, err := r.store.GetAgent(ctx, name)
	if err != nil {
		return nil, err
	}
	if err := checkStream(stored, entry); err != nil {
		return nil, err
	}
	queue = ownRows(stored, queue)
	for _, e := range queue {
		if bytes.Equal(e.Entry, entry) {
			return &Submission{State: SubmissionQueued, EntryHash: dnsidcrypto.EntryHash(entry)}, nil
		}
	}
	if result, ok, err := r.acceptedHead(stored, entry); ok || err != nil {
		return result, err
	}
	agent, err := project(stored, queue)
	if err != nil {
		return nil, err
	}
	state := submittedState(agent, queue)
	var tail ChainHead
	var bound uint64
	if state == dnsidlog.AgentStateActive {
		if tail, bound, err = r.queueTail(agent, queue); err != nil {
			return nil, err
		}
	}
	if err := r.validateRotation(agent, state, tail, entry); err != nil {
		return nil, err
	}
	// As in appendEntry, the lookup starts at the higher of the bound and
	// the size the log has shown, without a call.
	from := max(bound, r.logSize.Load())
	if err := r.journalEntry(ctx, name, tail.Sequence+1, dnsidlog.LogEventKeyRotation, entry, from); err != nil {
		return nil, err
	}
	return &Submission{State: SubmissionQueued, EntryHash: dnsidcrypto.EntryHash(entry)}, nil
}

// acceptedHead answers entry as logged, naming its new key, with ok true,
// when its exact bytes are the head's: the same rotation sent again after
// its finish. A copy signed otherwise shares the head's event ID but not
// its hash, and goes on to validation (log method Section 11.1).
func (r *Registry) acceptedHead(agent *Agent, entry []byte) (*Submission, bool, error) {
	hash := dnsidcrypto.EntryHash(entry)
	if agent.Head == nil || agent.Head.EntryHash != hash {
		return nil, false, nil
	}
	key, err := rotatedKey(entry)
	if err != nil {
		return nil, false, err
	}
	ref := string(r.streamReference(agent).FinalEventRef(agent.Head.Index))
	return &Submission{State: SubmissionLogged, EntryHash: hash, Index: agent.Head.Index, LogRef: ref, KeyID: key.KID()}, true, nil
}

// validateRotation validates a submitted KEY_ROTATION against agent, projected
// through its queue and in state, and tail, the entry it must follow: the
// entry itself first, then whose it is, the agent's state, its chain, its
// ts and new key, the key it replaces, and the signatures last. The chain
// comes early so that an entry the stream has moved past is refused for its
// place, whatever the clock.
func (r *Registry) validateRotation(agent *Agent, state dnsidlog.AgentState, tail ChainHead, entry []byte) error {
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
	if event.Type != dnsidlog.LogEventKeyRotation {
		return fmt.Errorf("%w: a %s entry, not a KEY_ROTATION", ErrInvalidEntry, event.Type)
	}
	if event.Domain != agent.FQDN {
		return fmt.Errorf("%w: the entry names %s, not %s", ErrPreparationMismatch, event.Domain, agent.FQDN)
	}
	if state != dnsidlog.AgentStateActive {
		return &TransitionError{From: state, To: dnsidlog.AgentStateActive}
	}
	var chain struct {
		Seq  uint64 `json:"seq"`
		Prev string `json:"prev_event_id"`
		Hash string `json:"prev_state_hash"`
	}
	if err := json.Unmarshal(entry, &chain); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidEntry, err)
	}
	if chain.Seq != tail.Sequence+1 || chain.Prev != tail.EventID || chain.Hash != tail.StateHash {
		return fmt.Errorf("%w; it might already be in the log, so read the status route's chain_head before preparing it again", ErrStaleChain)
	}
	// A head finished before heads kept ts is the ISSUANCE, which is
	// timestamped at the registration.
	after := tail.Timestamp
	if after.IsZero() {
		after = agent.CreatedAt.UTC().Truncate(time.Second)
	}
	switch {
	case event.Timestamp.After(r.now()):
		return fmt.Errorf("%w: the entry is timestamped %s, after the registry's clock", ErrInvalidEntry, event.Timestamp.UTC().Format(time.RFC3339))
	case event.Timestamp.Before(after):
		return fmt.Errorf("%w: the entry is timestamped %s, before the entry it follows", ErrInvalidEntry, event.Timestamp.UTC().Format(time.RFC3339))
	}
	key, err := eventKey(event)
	if err != nil {
		return fmt.Errorf("%w: new_ku: %w", ErrInvalidEntry, err)
	}
	if key.thumbprint() != event.NewOperationalThumbprint {
		return fmt.Errorf("%w: new_thumb is not the thumbprint of new_ku", ErrInvalidEntry)
	}
	switch key.thumbprint() {
	case agent.OperationalKey.thumbprint():
		return fmt.Errorf("%w: the new key is the current operational key of %s", ErrInvalidEntry, agent.FQDN)
	case r.signer.PublicJWK().thumbprint():
		return fmt.Errorf("%w: the new key is the entity key", ErrInvalidEntry)
	}
	if event.PreviousOperationalThumbprint != agent.OperationalKey.thumbprint() {
		return fmt.Errorf("%w; prepare the rotation again from the current key", ErrStaleKey)
	}
	previous, err := jwk.ParseKey(agent.OperationalKey.raw)
	if err != nil {
		return fmt.Errorf("registry: operational key of %s: %w", agent.FQDN, err)
	}
	keys := map[c2sptlog.SignerRole]jwk.Key{
		c2sptlog.SignerPreviousOperational: previous,
		c2sptlog.SignerNewOperational:      event.NewOperationalPublicKey,
	}
	if err := dnsidcrypto.VerifySignatures(submitted, entry, keys); err != nil {
		return fmt.Errorf("%w: %w", ErrSignatureInvalid, err)
	}
	return nil
}

// eventKey is a KEY_ROTATION's new_ku as ParseOperationalKey takes it.
func eventKey(event dnsidlog.LogEvent) (OperationalKey, error) {
	if event.NewOperationalPublicKey == nil {
		return OperationalKey{}, fmt.Errorf("%w: no key", ErrInvalidOperationalKey)
	}
	raw, err := json.Marshal(event.NewOperationalPublicKey)
	if err != nil {
		return OperationalKey{}, fmt.Errorf("%w: %w", ErrInvalidOperationalKey, err)
	}
	return ParseOperationalKey(raw)
}

// rotatedKey is the new key of a journaled KEY_ROTATION.
func rotatedKey(entry []byte) (OperationalKey, error) {
	event, err := entryEvent(entry)
	if err != nil {
		return OperationalKey{}, err
	}
	return eventKey(event)
}

// rotateKey makes a KEY_ROTATION's new key the agent's, when the agent's
// key is the one the entry replaces.
func rotateKey(a *Agent, entry []byte) error {
	event, err := entryEvent(entry)
	if err != nil {
		return err
	}
	if a.OperationalKey.thumbprint() != event.PreviousOperationalThumbprint {
		return fmt.Errorf("registry: the key of %s is not the one its KEY_ROTATION replaces", a.FQDN)
	}
	key, err := eventKey(event)
	if err != nil {
		return err
	}
	a.OperationalKey = key
	return nil
}
