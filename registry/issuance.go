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

// ErrNoLog reports an operation that needs the log on a registry that
// has none.
var ErrNoLog = errors.New("registry: the registry has no log")

// ErrNoIdempotencyKey reports a prepare with no idempotency key.
var ErrNoIdempotencyKey = errors.New("registry: an idempotency key is required")

// ErrIssuanceExists reports a prepare under an idempotency key other
// than the one the agent's preparation was made under.
var ErrIssuanceExists = errors.New("registry: an ISSUANCE preparation exists under another idempotency key")

// IssuanceState is where an agent's ISSUANCE preparation is.
type IssuanceState string

const (
	// IssuancePrepared is a preparation the agent has not submitted.
	IssuancePrepared IssuanceState = "prepared"
)

// Issuance is an agent's ISSUANCE preparation: the entry the registry
// prepared and signed with the entity key for the agent to countersign.
// An agent has at most one; it is nil until PrepareIssuance.
type Issuance struct {
	// KeyHash is the SHA-256 of the idempotency key the preparation was
	// made under, in hex, which a replay must repeat.
	KeyHash string `json:"key_hash"`
	// Prepared is the entry as prepared: the canonical envelope with the
	// entity's signature and no countersignature.
	Prepared []byte `json:"prepared"`
	// State is where the preparation is.
	State IssuanceState `json:"state"`
}

// hashHex is the SHA-256 of b in hex: how an idempotency key is kept and
// compared.
func hashHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// PrepareIssuance builds the agent's ISSUANCE entry, signs it with the
// entity key and keeps it on the agent for the agent to countersign,
// under the idempotency key: a call with the same key returns the same
// bytes with replayed true, whatever has happened to the preparation
// since; one with another key is refused. It returns the entry, the log
// reference the entry is bound to, which the caller passes to dnsid-go
// to parse and sign it, and whether it was a replay. It returns ErrNoLog,
// ErrNoIdempotencyKey, ErrInvalidDomain, ErrAgentNotFound,
// ErrIssuanceExists, or a *TransitionError for an agent not in
// PROVISIONING, since the entry is what moves it to ACTIVE.
func (r *Registry) PrepareIssuance(ctx context.Context, fqdn, idempotencyKey string) (entry []byte, lr string, replayed bool, err error) {
	if r.tlog == nil {
		return nil, "", false, ErrNoLog
	}
	if idempotencyKey == "" {
		return nil, "", false, ErrNoIdempotencyKey
	}
	name, err := dnsid.NormalizeFQDN(fqdn)
	if err != nil {
		return nil, "", false, fmt.Errorf("%w: %w", ErrInvalidDomain, err)
	}
	keyHash := hashHex([]byte(idempotencyKey))
	err = r.store.InTransaction(ctx, func(tx Store) error {
		agent, err := tx.GetAgent(ctx, name)
		if err != nil {
			return err
		}
		if agent.Issuance != nil {
			if agent.Issuance.KeyHash != keyHash {
				return fmt.Errorf("%w: %s", ErrIssuanceExists, agent.FQDN)
			}
			entry, lr, replayed = bytes.Clone(agent.Issuance.Prepared), r.streamReference(agent).String(), true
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
		agent.Issuance = &Issuance{KeyHash: keyHash, Prepared: prepared, State: IssuancePrepared}
		if err := tx.UpdateAgent(ctx, agent); err != nil {
			return err
		}
		entry, lr = bytes.Clone(prepared), r.streamReference(agent).String()
		return nil
	})
	if err != nil {
		return nil, "", false, err
	}
	return entry, lr, replayed, nil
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
