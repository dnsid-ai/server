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

// ErrNoTransparencyLog reports an operation that needs the transparency
// log on a registry configured without one.
var ErrNoTransparencyLog = errors.New("registry: no transparency log is configured")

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
	// IssuancePrepared is a preparation the agent has not submitted.
	IssuancePrepared IssuanceState = "prepared"
	// IssuanceSubmitting is a preparation whose countersigned entry was
	// accepted and handed to the log, and not yet recorded as appended.
	IssuanceSubmitting IssuanceState = "submitting"
	// IssuanceAccepted is a preparation whose entry is in the log.
	IssuanceAccepted IssuanceState = "accepted"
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
	// EntryHash is the SHA-256 of the countersigned entry as submitted,
	// in hex, from IssuanceSubmitting on.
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
// whether it already existed, or ErrNoTransparencyLog, ErrInvalidDomain,
// ErrAgentNotFound, or a *TransitionError for an agent not in
// PROVISIONING, since the entry is what moves it to ACTIVE.
func (r *Registry) PrepareIssuance(ctx context.Context, fqdn string) (entry []byte, existing bool, err error) {
	if r.tlog == nil {
		return nil, false, ErrNoTransparencyLog
	}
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
		if err := assignStream(agent); err != nil {
			return err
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

// Activate takes the agent's countersigned ISSUANCE entry, journals it
// and marks it submitting; the entry is appended after the call returns,
// and its finish moves the agent to ACTIVE and republishes its records
// (ADR 0001). The countersignature is the proof that the agent holds the
// key it registered. entry must be the bytes PrepareIssuance answered
// with the operational countersignature added and nothing else changed.
// It returns the preparation as IssuanceSubmitting, with the entry's
// hash, until the entry is in the log, and then as IssuanceAccepted with
// its index and final reference; the same bytes sent again answer
// whichever holds. It returns ErrNoTransparencyLog, ErrInvalidDomain,
// ErrAgentNotFound, ErrIssuanceNotPrepared, ErrEntryBusy while another
// call holds the agent before its entry is marked, ErrLogUnavailable
// when the log did not answer before anything was journaled,
// ErrEntryIndeterminate for an entry marked submitting whose journal row
// is lost, a *TransitionError for an agent that left PROVISIONING, and
// ErrInvalidEntry, ErrPreparationMismatch and ErrSignatureInvalid for the
// entry.
func (r *Registry) Activate(ctx context.Context, fqdn string, entry []byte) (*Issuance, error) {
	if r.tlog == nil {
		return nil, ErrNoTransparencyLog
	}
	name, err := dnsid.NormalizeFQDN(fqdn)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidDomain, err)
	}
	if !r.claim(name) {
		agent, err := r.store.GetAgent(ctx, name)
		if err != nil {
			return nil, err
		}
		result, ok, err := r.submitted(ctx, agent, entry)
		if err == nil && !ok {
			err = fmt.Errorf("%w: %s", ErrEntryBusy, name)
		}
		return result, err
	}
	result, err := r.acknowledge(ctx, name, entry)
	r.release(name)
	if err == nil && result.State == IssuanceSubmitting {
		select {
		case r.acknowledged <- name:
		default:
			// The next pass resumes it.
		}
	}
	return result, err
}

// acknowledge is Activate under the claim: it answers bytes already
// submitted from the agent as stored, and journals and marks a first
// submission.
func (r *Registry) acknowledge(ctx context.Context, name string, entry []byte) (*Issuance, error) {
	agent, err := r.store.GetAgent(ctx, name)
	if err != nil {
		return nil, err
	}
	if result, ok, err := r.submitted(ctx, agent, entry); ok || err != nil {
		return result, err
	}
	if agent.Issuance == nil {
		return nil, fmt.Errorf("%w for %s", ErrIssuanceNotPrepared, agent.FQDN)
	}
	if agent.State != dnsidlog.AgentStateProvisioning {
		return nil, &TransitionError{From: agent.State, To: dnsidlog.AgentStateActive}
	}
	if err := r.checkCountersigned(ctx, agent, entry); err != nil {
		return nil, err
	}
	from, err := r.tlog.Size(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: reading the log's size: %w", ErrLogUnavailable, err)
	}
	err = r.journalEntry(ctx, name, dnsidlog.LogEventIssuance, entry, from)
	if errors.Is(err, ErrPendingEntryExists) {
		// A row for an agent still prepared was never marked: resume
		// drops it, and the entry is journaled again.
		if _, _, err := r.resumeBounded(ctx, name, appendIfAbsent); err != nil && !errors.Is(err, errEntryDropped) {
			return nil, err
		}
		err = r.journalEntry(ctx, name, dnsidlog.LogEventIssuance, entry, from)
	}
	if err != nil {
		return nil, err
	}
	var marked *Issuance
	err = r.store.InTransaction(ctx, func(tx Store) error {
		agent, err := tx.GetAgent(ctx, name)
		if err != nil {
			return err
		}
		if agent.State != dnsidlog.AgentStateProvisioning {
			return &TransitionError{From: agent.State, To: dnsidlog.AgentStateActive}
		}
		if agent.Issuance == nil || agent.Issuance.State != IssuancePrepared {
			return fmt.Errorf("registry: the ISSUANCE preparation of %s changed while its entry was checked", agent.FQDN)
		}
		agent.Issuance.State, agent.Issuance.EntryHash = IssuanceSubmitting, hashHex(entry)
		marked = agent.Issuance.clone()
		return tx.UpdateAgent(ctx, agent)
	})
	if err != nil {
		// Never marked, so nothing is appended; a row the delete leaves
		// is an orphan the next pass drops.
		_ = r.journal.Delete(ctx, name)
		return nil, err
	}
	return marked, nil
}

// submitted answers entry from agent as stored when its preparation was
// submitted already, with ok true; it needs no claim, so a duplicate is
// answered while another call appends. ok is false for a preparation not
// submitted yet, or none.
func (r *Registry) submitted(ctx context.Context, agent *Agent, entry []byte) (result *Issuance, ok bool, err error) {
	name, issuance := agent.FQDN, agent.Issuance
	if issuance == nil || issuance.State == IssuancePrepared {
		return nil, false, nil
	}
	if issuance.EntryHash != hashHex(entry) {
		return nil, true, fmt.Errorf("%w: the entry submitted for %s has another hash", ErrPreparationMismatch, agent.FQDN)
	}
	if issuance.State == IssuanceAccepted {
		return issuance.clone(), true, nil
	}
	if agent.State != dnsidlog.AgentStateProvisioning {
		return nil, true, &TransitionError{From: agent.State, To: dnsidlog.AgentStateActive}
	}
	_, err = r.journal.Get(ctx, name)
	if errors.Is(err, ErrNoPendingEntry) {
		// The finish may have completed the row since the agent was read.
		if agent, err = r.store.GetAgent(ctx, name); err != nil {
			return nil, true, err
		}
		if agent.Issuance != nil && agent.Issuance.State == IssuanceAccepted && agent.Issuance.EntryHash == issuance.EntryHash {
			return agent.Issuance.clone(), true, nil
		}
		return nil, true, fmt.Errorf("%w: %s is marked submitting with no pending entry", ErrEntryIndeterminate, name)
	}
	if err != nil {
		return nil, true, err
	}
	return issuance.clone(), true, nil
}

// Acknowledged carries the name of each agent whose ISSUANCE entry
// Activate acknowledged, for ResumeAcknowledged to append; a name that
// does not fit is dropped, and ResumePending finishes the entry. An
// importer who builds the registry without serve must run
// ResumeAcknowledged on these names.
func (r *Registry) Acknowledged() <-chan string {
	return r.acknowledged
}

// ResumeAcknowledged appends and finishes the agent's acknowledged entry
// through the one resume path, under the resume timeout. It returns nil
// when the entry is finished or nothing is pending for the agent,
// ErrEntryBusy, doing nothing, while another call holds the agent, since
// that call or the next pass finishes the entry, and resume's errors
// otherwise, with the row kept for the next pass.
func (r *Registry) ResumeAcknowledged(ctx context.Context, fqdn string) error {
	if !r.claim(fqdn) {
		return fmt.Errorf("%w: %s", ErrEntryBusy, fqdn)
	}
	defer r.release(fqdn)
	_, _, err := r.resumeBounded(ctx, fqdn, appendIfAbsent)
	if errors.Is(err, errEntryDropped) || errors.Is(err, ErrNoPendingEntry) {
		return nil
	}
	return err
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
