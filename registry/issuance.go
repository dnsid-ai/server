package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/lestrrat-go/jwx/v3/jwk"
)

// ErrIssuanceNotPrepared reports a submit for an agent that has no
// preparation to compare the entry with.
var ErrIssuanceNotPrepared = errors.New("registry: no ISSUANCE entry is prepared")

// ErrInvalidEntry reports a submitted entry the registry cannot take:
// not a c2sp-tlog envelope for the agent's stream, not an ISSUANCE, or
// not in canonical form. The error wraps the reason.
var ErrInvalidEntry = errors.New("registry: invalid entry")

// ErrPreparationMismatch reports a submitted entry whose signed bytes
// differ from the preparation's, or from the entry already accepted.
var ErrPreparationMismatch = errors.New("registry: the entry differs from its preparation")

// ErrSignatureInvalid reports a submitted entry whose signatures do not
// verify against the keys it names, or that lacks the countersignature.
// The error wraps the reason.
var ErrSignatureInvalid = errors.New("registry: the entry's signatures do not verify")

// IssuanceState is where an agent's ISSUANCE preparation is.
type IssuanceState string

const (
	// IssuancePrepared is a preparation whose entry is not in the log:
	// not submitted, or journaled and not yet finished.
	IssuancePrepared IssuanceState = "prepared"
	// IssuanceSubmitting is Activate's answer for an entry journaled and
	// not yet in the log. It is never stored: the journal row records it.
	IssuanceSubmitting IssuanceState = "submitting"
	// IssuanceAccepted is a preparation whose entry is in the log.
	IssuanceAccepted IssuanceState = "accepted"
	// IssuanceCancelled is a preparation whose agent was cancelled before
	// its entry was submitted.
	IssuanceCancelled IssuanceState = "cancelled"
)

// Issuance is an agent's ISSUANCE preparation and what became of it: the
// entry the registry prepared and signed with the entity key for the agent
// to countersign, then the hash, index and reference of the entry once
// submitted. An agent has at most one; it is nil until PrepareIssuance.
type Issuance struct {
	// Prepared is the entry as prepared: the canonical envelope with the
	// entity's signature and no countersignature.
	Prepared []byte `json:"prepared"`
	// State is where the preparation is.
	State IssuanceState `json:"state"`
	// EntryHash is the SHA-256 of the countersigned entry, in hex, once
	// accepted.
	EntryHash string `json:"entry_hash,omitempty"`
	// Index is the entry's index in the log, once accepted.
	Index uint64 `json:"index"`
	// LogRef is the entry's final event reference, <lr>@<index>, once
	// accepted.
	LogRef string `json:"lr,omitempty"`
}

// clone returns a copy that shares nothing with i.
func (i *Issuance) clone() *Issuance {
	if i == nil {
		return nil
	}
	c := *i
	c.Prepared = bytes.Clone(i.Prepared)
	return &c
}

// hashHex is the SHA-256 of b in hex: how an entry is kept and compared.
func hashHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// PrepareIssuance builds the agent's ISSUANCE entry, signs it with the
// entity key and keeps it on the agent for the agent to countersign. An
// agent has one preparation: a later call returns the existing bytes
// with existing true, whatever has happened to them since. The entry
// names the agent's stream in its lr member. It returns the entry and
// whether it already existed, or ErrInvalidDomain,
// ErrAgentNotFound, or a *TransitionError for an agent not in
// PROVISIONING, since the entry is what moves it to ACTIVE.
func (r *Registry) PrepareIssuance(ctx context.Context, fqdn string) (entry []byte, existing bool, err error) {
	name, err := dnsid.NormalizeFQDN(fqdn)
	if err != nil {
		return nil, false, fmt.Errorf("%w: %w", ErrInvalidDomain, err)
	}
	err = r.store.InTransaction(ctx, func(tx Store) error {
		agent, err := tx.GetAgent(ctx, name)
		if err != nil {
			return err
		}
		if agent.Issuance != nil {
			entry, existing = bytes.Clone(agent.Issuance.Prepared), true
			return nil
		}
		if agent.State != dnsidlog.AgentStateProvisioning {
			return &TransitionError{From: agent.State, To: dnsidlog.AgentStateActive}
		}
		prepared, err := r.prepareIssuance(ctx, agent)
		if err != nil {
			return err
		}
		agent.Issuance = &Issuance{Prepared: prepared, State: IssuancePrepared}
		if err := tx.UpdateAgent(ctx, agent); err != nil {
			return err
		}
		entry = bytes.Clone(prepared)
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return entry, existing, nil
}

// prepareIssuance builds and entity-signs the agent's ISSUANCE entry: the
// event dnsid-go defines for the agent's stream, with the entity as gi,
// the agent's operational key and the entity key, timestamped now to the
// second, and the entity's signature over its canonical bytes.
func (r *Registry) prepareIssuance(ctx context.Context, agent *Agent) ([]byte, error) {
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
		Timestamp:                   r.now().UTC().Truncate(time.Second),
		GovernanceID:                r.entity,
		InitialOperationalPublicKey: operational,
		InitialEntityPublicKey:      entity.key,
	}
	prepared, err := client.PrepareEvent(event)
	if err != nil {
		return nil, fmt.Errorf("registry: preparing the ISSUANCE entry of %s: %w", agent.FQDN, err)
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

// Activate takes the agent's countersigned ISSUANCE entry and journals
// it; from then on it counts as submitted, and Run appends it after the
// call returns. The resume after the journal write publishes the agent's
// records, before the entry is in the log, and the finish moves the agent
// to ACTIVE, unless a REVOCATION or RETIREMENT is queued behind it (ADR
// 0001, ADR 0008). The countersignature is the proof that the agent holds
// the key it registered. entry must be the bytes
// PrepareIssuance answered with the operational countersignature added
// and nothing else changed. It returns IssuanceSubmitting with the
// entry's hash until the entry is in the log, and then the preparation as
// IssuanceAccepted with its index and final reference; the same bytes
// sent again answer whichever holds. It returns ErrInvalidDomain,
// ErrAgentNotFound, ErrIssuanceNotPrepared, ErrEntryBusy while another
// call holds the agent before its entry is journaled, ErrLogUnavailable
// when the log did not answer before anything was journaled, a
// *TransitionError for an agent that left PROVISIONING, and
// ErrInvalidEntry, ErrPreparationMismatch and ErrSignatureInvalid for the
// entry.
func (r *Registry) Activate(ctx context.Context, fqdn string, entry []byte) (*Issuance, error) {
	name, err := dnsid.NormalizeFQDN(fqdn)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidDomain, err)
	}
	claimed := r.claim(name)
	result, err := r.activate(ctx, name, entry, claimed)
	if !claimed {
		return result, err
	}
	r.release(name)
	if err == nil && result.State == IssuanceSubmitting {
		select {
		case r.acknowledged <- name:
		default:
			// The resume pending process resumes it.
		}
	}
	return result, err
}

// activate answers bytes already submitted. Without the claim anything
// else is busy; with it, a first submission is checked and journaled at
// sequence 0. Nothing is written to the store, so nothing can fail after
// the journal write.
func (r *Registry) activate(ctx context.Context, name string, entry []byte, claimed bool) (*Issuance, error) {
	queue, err := r.journal.Pending(ctx, name)
	if err != nil {
		return nil, err
	}
	agent, err := r.store.GetAgent(ctx, name)
	if err != nil {
		return nil, err
	}
	if result, ok, err := submitted(agent, queue, entry); ok || err != nil {
		return result, err
	}
	if !claimed {
		return nil, fmt.Errorf("%w: %s", ErrEntryBusy, name)
	}
	if agent.Issuance == nil {
		return nil, fmt.Errorf("%w for %s", ErrIssuanceNotPrepared, agent.FQDN)
	}
	if agent.State != dnsidlog.AgentStateProvisioning || agent.Head != nil {
		return nil, &TransitionError{From: agent.State, To: dnsidlog.AgentStateActive}
	}
	if err := r.checkCountersigned(ctx, agent, entry); err != nil {
		return nil, err
	}
	from, err := r.tlog.Size(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: reading the log's size: %w", ErrLogUnavailable, err)
	}
	r.sawLogSize(from)
	if err := r.journalEntry(ctx, name, 0, dnsidlog.LogEventIssuance, entry, from); err != nil {
		return nil, err
	}
	return submitting(agent.Issuance, entry), nil
}

// submitting is the answer for entry journaled against the preparation.
func submitting(prepared *Issuance, entry []byte) *Issuance {
	result := prepared.clone()
	result.State, result.EntryHash = IssuanceSubmitting, hashHex(entry)
	return result
}

// submitted answers entry when the agent's preparation was submitted
// already, with ok true: from the store once accepted, and from the
// agent's queue while its ISSUANCE is journaled. The queue is read before
// the agent, since a row leaves only after the store holds its finish. ok
// is false for a preparation not submitted yet, or none.
func submitted(agent *Agent, queue []*PendingEntry, entry []byte) (result *Issuance, ok bool, err error) {
	issuance := agent.Issuance
	switch {
	case issuance == nil:
		return nil, false, nil
	case issuance.State == IssuanceAccepted:
		if issuance.EntryHash != hashHex(entry) {
			return nil, true, fmt.Errorf("%w: the entry submitted for %s has another hash", ErrPreparationMismatch, agent.FQDN)
		}
		return issuance.clone(), true, nil
	case issuance.State == IssuanceCancelled:
		return nil, true, &TransitionError{From: agent.State, To: dnsidlog.AgentStateActive}
	}
	for _, e := range queue {
		if e.Type != dnsidlog.LogEventIssuance {
			continue
		}
		if !bytes.Equal(e.Entry, entry) {
			return nil, true, fmt.Errorf("%w: the entry submitted for %s has another hash", ErrPreparationMismatch, agent.FQDN)
		}
		return submitting(issuance, entry), true, nil
	}
	return nil, false, nil
}

// resumeAcknowledged settles the agent's queue through resume, waiting
// for a call that holds the agent. It returns whether rows are left,
// ErrEntryBusy when ctx ends while it waits, and resume's error.
func (r *Registry) resumeAcknowledged(ctx context.Context, fqdn string) (bool, error) {
	if err := r.claimWait(ctx, fqdn); err != nil {
		return false, err
	}
	defer r.release(fqdn)
	_, pending, err := r.resume(ctx, fqdn)
	return pending, err
}

// checkCountersigned checks a submitted entry against the agent's
// preparation the way the log method defines it: it parses as an entry
// of the agent's stream, it is an ISSUANCE, the bytes the signatures
// cover are the preparation's, the entity's and the operational
// signatures both verify against the keys the entry names, and the bytes
// are the canonical form dnsid-go would append.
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
	prepared, err := client.ParsePreparedEvent(agent.Issuance.Prepared)
	if err != nil {
		return fmt.Errorf("registry: the preparation of %s does not parse: %w", agent.FQDN, err)
	}
	if !bytes.Equal(prepared.SignedBytes(), submitted.SignedBytes()) {
		return fmt.Errorf("%w: the signed bytes of %s differ from the preparation's", ErrPreparationMismatch, agent.FQDN)
	}
	canonical, err := client.PreparedEntryBytes(ctx, submitted)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrSignatureInvalid, err)
	}
	if !bytes.Equal(canonical, entry) {
		return fmt.Errorf("%w: the entry is not in canonical form", ErrInvalidEntry)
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
