package registry

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/lestrrat-go/jwx/v3/jwk"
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

// SubmissionState is where a submitted entry is.
type SubmissionState string

const (
	// SubmissionSubmitting is an entry journaled and not yet in the log.
	SubmissionSubmitting SubmissionState = "submitting"
	// SubmissionAccepted is an entry in the log.
	SubmissionAccepted SubmissionState = "accepted"
)

// Submission is Submit's answer: the entry's hash, and once it is in the
// log its index and final event reference, <lr>@<index>.
type Submission struct {
	State     SubmissionState
	EntryHash string
	Index     uint64
	LogRef    string
}

// hashHex is the SHA-256 of b in hex: how an entry is kept and compared.
func hashHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// PreparedIssuance builds and entity-signs the agent's ISSUANCE entry,
// timestamped at its registration, for the agent to countersign; the same
// agent always gets the same bytes, and it writes nothing. It returns
// Get's errors and the signer's.
func (r *Registry) PreparedIssuance(ctx context.Context, fqdn string) ([]byte, error) {
	agent, err := r.Get(ctx, fqdn)
	if err != nil {
		return nil, err
	}
	return r.prepareIssuance(ctx, agent, agent.CreatedAt)
}

// prepareIssuance builds and entity-signs the agent's ISSUANCE entry: the
// event dnsid-go defines for the agent's stream, with the entity as gi,
// the agent's operational key and the entity key, timestamped at, to
// the second, and the entity's signature over its canonical bytes. The
// key is the only member a caller sets that dnsid-go can refuse, so a
// refused event is ErrInvalidOperationalKey.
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

// Submit takes an entry the agent signed for its stream, by its type: an
// ISSUANCE goes to Activate, and a KEY_ROTATION signed with the agent's
// current key and its new one is checked and journaled, and Run appends
// it and makes the new key current once it is in the log; any other entry
// gets Activate's answer. A KEY_ROTATION answers as an ISSUANCE does:
// SubmissionSubmitting while it is journaled and SubmissionAccepted once
// it is the agent's head, for the same bytes sent again. For it Submit
// returns ErrInvalidDomain, ErrAgentNotFound, ErrEntryBusy when ctx ends
// while it waits for another call on the agent, ErrInvalidEntry for an
// entry that does not parse for the agent's stream, is timestamped after
// the registry's clock or before the entry it follows, is not in
// canonical form, or whose new key is refused, is the current key or the
// entity key, ErrPreparationMismatch for another agent's entry, a
// *TransitionError for an agent that is not ACTIVE once its queue is
// counted, ErrStaleKey when the key it replaces is not the current one,
// ErrStaleChain when it does not follow the last entry submitted,
// ErrSignatureInvalid for a missing or failing signature,
// ErrLogUnavailable while an accepted entry is read back, and the
// journal's or the store's error.
func (r *Registry) Submit(ctx context.Context, fqdn string, entry []byte) (*Submission, error) {
	var typed struct {
		Type dnsidlog.LogEventType `json:"type"`
	}
	if json.Unmarshal(entry, &typed) != nil || typed.Type != dnsidlog.LogEventKeyRotation {
		return r.Activate(ctx, fqdn, entry)
	}
	name, err := dnsid.NormalizeFQDN(fqdn)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidDomain, err)
	}
	return r.rotate(ctx, name, entry)
}

// Activate checks the agent's countersigned ISSUANCE entry, its fields
// and both signatures, and journals it; from then on it counts as
// submitted, and Run appends it and moves the agent to ACTIVE (ADR 0001,
// ADR 0008). It returns SubmissionSubmitting with the entry's hash until
// the entry is in the log, then SubmissionAccepted with its index and
// final reference; the same bytes sent again answer whichever holds,
// until a later entry is the agent's head. It returns ErrInvalidDomain,
// ErrAgentNotFound, ErrEntryBusy while another call holds the agent
// before its entry is journaled, ErrLogUnavailable when the log did not
// answer before anything was journaled or, once the entry is accepted,
// while it is read back, a *TransitionError for an agent that left
// PROVISIONING other than through this entry, or whose head has moved
// past it, and ErrInvalidEntry, ErrPreparationMismatch and
// ErrSignatureInvalid for the entry.
func (r *Registry) Activate(ctx context.Context, fqdn string, entry []byte) (*Submission, error) {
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
	if err == nil && result.State == SubmissionSubmitting {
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
func (r *Registry) activate(ctx context.Context, name string, entry []byte, claimed bool) (*Submission, error) {
	queue, err := r.journal.Pending(ctx, name)
	if err != nil {
		return nil, err
	}
	agent, err := r.store.GetAgent(ctx, name)
	if err != nil {
		return nil, err
	}
	if result, ok, err := r.submitted(ctx, agent, queue, entry); ok || err != nil {
		return result, err
	}
	if !claimed {
		return nil, fmt.Errorf("%w: %s", ErrEntryBusy, name)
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
	r.sawLogSize(from)
	if err := r.journalEntry(ctx, name, 0, dnsidlog.LogEventIssuance, entry, from); err != nil {
		return nil, err
	}
	return &Submission{State: SubmissionSubmitting, EntryHash: hashHex(entry)}, nil
}

// submitted answers entry when the agent's ISSUANCE was submitted
// already, with ok true: from the log once the agent has a head, and from
// the agent's queue while its ISSUANCE is journaled. The queue is read
// before the agent, since a row leaves only after the store holds its
// finish. ok is false for an ISSUANCE not submitted yet.
func (r *Registry) submitted(ctx context.Context, agent *Agent, queue []*PendingEntry, entry []byte) (result *Submission, ok bool, err error) {
	if agent.Head != nil {
		index, err := r.loggedIssuance(ctx, agent, entry)
		if err != nil {
			return nil, true, err
		}
		ref := string(r.streamReference(agent).FinalEventRef(index))
		return &Submission{State: SubmissionAccepted, EntryHash: hashHex(entry), Index: index, LogRef: ref}, true, nil
	}
	for _, e := range queue {
		if e.Type != dnsidlog.LogEventIssuance {
			continue
		}
		if !bytes.Equal(e.Entry, entry) {
			return nil, true, fmt.Errorf("%w: the entry submitted for %s has another hash", ErrPreparationMismatch, agent.FQDN)
		}
		return &Submission{State: SubmissionSubmitting, EntryHash: hashHex(entry)}, true, nil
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
	logged, err := r.tlog.Find(ctx, agent.FQDN, agent.Head.Index)
	if err != nil {
		return 0, fmt.Errorf("%w: reading the ISSUANCE of %s: %w", ErrLogUnavailable, agent.FQDN, err)
	}
	if len(logged) == 0 || logged[0].Index != agent.Head.Index || !bytes.Equal(logged[0].Entry, entry) {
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
// registry's clock, both signatures verify, and the bytes are canonical.
// An ISSUANCE starts its stream, so no earlier ts exists to regress from.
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
