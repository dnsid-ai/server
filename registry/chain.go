package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
)

// ChainHead is the last entry of the agent's stream the registry
// finished: what the next entry chains from. It is used only to build
// that entry, never served as evidence of publication.
type ChainHead struct {
	// Sequence is the entry's seq: zero for the ISSUANCE.
	Sequence uint64 `json:"seq"`
	// EventID is the entry's logical event ID (log method Section 8.1).
	EventID string `json:"event_id"`
	// StateHash is the hash of the state after the entry, the next
	// entry's prev_state_hash (log method Section 13.1).
	StateHash string `json:"state_hash"`
	// Index is the entry's index in the log.
	Index uint64 `json:"index"`
}

// stateHash is the log method's hash of a lifecycle state:
// base64url-no-pad(SHA-256("dnsid-c2sp-state-v1" || JCS(state))), the
// state being exactly these four members, all strings.
func stateHash(fqdn, status, entityThumb, operationalThumb string) string {
	// The members in JCS order, encoded without HTML escaping as JCS does.
	state := struct {
		EntityThumb      string `json:"entity_thumb"`
		FQDN             string `json:"fqdn"`
		OperationalThumb string `json:"operational_thumb"`
		Status           string `json:"status"`
	}{entityThumb, fqdn, operationalThumb, status}
	var canonical bytes.Buffer
	enc := json.NewEncoder(&canonical)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(state) // four strings always encode
	digest := sha256.New()
	digest.Write([]byte("dnsid-c2sp-state-v1"))
	digest.Write(bytes.TrimSuffix(canonical.Bytes(), []byte("\n")))
	return base64.RawURLEncoding.EncodeToString(digest.Sum(nil))
}

// entryChain reads an entry as the registry built it: its logical event
// ID, and the sequence and predecessor's event ID it names. The entry
// carries its own lr, so no stream is needed to parse it.
func entryChain(entry []byte) (id string, seq uint64, prev string, err error) {
	var named struct {
		LR   string `json:"lr"`
		Seq  uint64 `json:"seq"`
		Prev string `json:"prev_event_id"`
	}
	if err := json.Unmarshal(entry, &named); err != nil {
		return "", 0, "", fmt.Errorf("registry: the entry is not JSON: %w", err)
	}
	client, err := c2sptlog.New(named.LR)
	if err != nil {
		return "", 0, "", fmt.Errorf("registry: the entry's lr: %w", err)
	}
	prepared, err := client.ParsePreparedEvent(entry)
	if err != nil {
		return "", 0, "", fmt.Errorf("registry: the entry does not parse: %w", err)
	}
	return c2sptlog.EventID(prepared.SignedBytes()), named.Seq, named.Prev, nil
}

// impliedStates is the state each entry type leaves the agent in.
var impliedStates = map[dnsidlog.LogEventType]dnsidlog.AgentState{
	dnsidlog.LogEventIssuance:   dnsidlog.AgentStateActive,
	dnsidlog.LogEventRevocation: dnsidlog.AgentStateRevoked,
	dnsidlog.LogEventRetirement: dnsidlog.AgentStateRetired,
}

// link is the head the agent has once e is finished, Index aside. The
// state hash is of the state e implies, whatever state the agent is in,
// so a REVOCATION queued behind an ISSUANCE chains to its ACTIVE hash. It
// also returns e's predecessor's event ID.
func (r *Registry) link(agent *Agent, e *PendingEntry) (head ChainHead, prev string, err error) {
	state, ok := impliedStates[e.Type]
	if !ok {
		return ChainHead{}, "", fmt.Errorf("registry: no finish for a %s entry", e.Type)
	}
	id, seq, prev, err := entryChain(e.Entry)
	if err != nil {
		return ChainHead{}, "", err
	}
	hash := stateHash(agent.FQDN, string(state), r.signer.PublicJWK().thumbprint(), agent.OperationalKey.thumbprint())
	return ChainHead{Sequence: seq, EventID: id, StateHash: hash}, prev, nil
}

// signSuccessor builds event as the next entry of the agent's stream,
// chained to tail, and signs it with the entity key alone. It sets the
// signature through the event's fields because dnsid-go's
// SignPreparedEvent needs the stream's history to find the entity key.
func (r *Registry) signSuccessor(agent *Agent, tail ChainHead, event dnsidlog.LogEvent) ([]byte, error) {
	client, err := c2sptlog.New(r.streamReference(agent).String())
	if err != nil {
		return nil, fmt.Errorf("registry: log reference of %s: %w", agent.FQDN, err)
	}
	chain := c2sptlog.Chain{Sequence: tail.Sequence + 1, PreviousEventID: tail.EventID, PreviousStateHash: tail.StateHash}
	unsigned, err := client.PrepareEventWithChain(event, chain)
	if err != nil {
		return nil, fmt.Errorf("registry: preparing the %s entry of %s: %w", event.Type, agent.FQDN, err)
	}
	sig, err := r.signer.Sign(unsigned.SignedBytes())
	if err != nil {
		return nil, fmt.Errorf("registry: signing the %s entry of %s: %w", event.Type, agent.FQDN, err)
	}
	event.InitialEntityKid = r.signer.PublicJWK().KID()
	event.InitialEntitySignature = base64.RawURLEncoding.EncodeToString(sig)
	signed, err := client.PrepareEventWithChain(event, chain)
	if err != nil {
		return nil, fmt.Errorf("registry: preparing the %s entry of %s: %w", event.Type, agent.FQDN, err)
	}
	if !bytes.Equal(signed.SignedBytes(), unsigned.SignedBytes()) {
		return nil, fmt.Errorf("registry: the signed bytes of the %s entry of %s changed when it was signed", event.Type, agent.FQDN)
	}
	raw, err := signed.Bytes()
	if err != nil {
		return nil, fmt.Errorf("registry: encoding the %s entry of %s: %w", event.Type, agent.FQDN, err)
	}
	return raw, nil
}

// restoreHead stores the chain head of an agent whose ISSUANCE was
// accepted before chain heads were kept, rebuilt from the entry the log
// holds at the accepted index. It returns ErrLogUnavailable when the log
// does not answer, and ErrNoChainHead when it lacks the entry.
func (r *Registry) restoreHead(ctx context.Context, agent *Agent) (*Agent, error) {
	issuance := agent.Issuance
	logged, err := r.tlog.Find(ctx, agent.FQDN, issuance.Index)
	if err != nil {
		return nil, fmt.Errorf("%w: reading the ISSUANCE of %s: %w", ErrLogUnavailable, agent.FQDN, err)
	}
	i := slices.IndexFunc(logged, func(l LoggedEntry) bool {
		return l.Index == issuance.Index && hashHex(l.Entry) == issuance.EntryHash
	})
	if i < 0 {
		return nil, fmt.Errorf("%w: the log holds no ISSUANCE of %s at index %d", ErrNoChainHead, agent.FQDN, issuance.Index)
	}
	head, err := issuanceHead(agent.FQDN, logged[i])
	if err != nil {
		return nil, err
	}
	err = r.store.InTransaction(ctx, func(tx Store) error {
		stored, err := tx.GetAgent(ctx, agent.FQDN)
		if err != nil {
			return err
		}
		agent = stored
		if agent.Head != nil {
			return nil
		}
		agent.Head = head
		return tx.UpdateAgent(ctx, agent)
	})
	if err != nil {
		return nil, err
	}
	return agent, nil
}

// issuanceHead is the chain head an ISSUANCE entry leaves: sequence zero,
// its event ID, and the hash of the ACTIVE state over the keys it names.
func issuanceHead(fqdn string, l LoggedEntry) (*ChainHead, error) {
	id, _, _, err := entryChain(l.Entry)
	if err != nil {
		return nil, err
	}
	var keys struct {
		EK json.RawMessage `json:"ek"`
		KU json.RawMessage `json:"ku"`
	}
	if err := json.Unmarshal(l.Entry, &keys); err != nil {
		return nil, fmt.Errorf("registry: reading the keys of the ISSUANCE of %s: %w", fqdn, err)
	}
	ek, err := ParseOperationalKey(keys.EK)
	if err != nil {
		return nil, fmt.Errorf("registry: the entity key of the ISSUANCE of %s: %w", fqdn, err)
	}
	ku, err := ParseOperationalKey(keys.KU)
	if err != nil {
		return nil, fmt.Errorf("registry: the operational key of the ISSUANCE of %s: %w", fqdn, err)
	}
	return &ChainHead{Sequence: 0, EventID: id, StateHash: stateHash(fqdn, string(dnsidlog.AgentStateActive), ek.thumbprint(), ku.thumbprint()), Index: l.Index}, nil
}
