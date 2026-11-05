package registry

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/lestrrat-go/jwx/v3/jwk"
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
// entity key or a key the entry cannot carry, and the journal's or the
// store's error.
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
		return nil, fmt.Errorf("%w: %q names neither the thumbprint nor the kid of the key of %s, whose kid is %s", ErrStaleKey, previousKeyID, name, current.KID())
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
		Timestamp:                     r.now().UTC().Truncate(time.Second),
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
