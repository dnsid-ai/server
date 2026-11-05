package registry

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
)

// ChainHead is the last entry of the agent's stream the registry
// finished: what the next entry chains from. The status route reports its
// type and index as where to look in the log, never as evidence of
// publication.
type ChainHead struct {
	// Type is the entry's lifecycle event type.
	Type dnsidlog.LogEventType `json:"type"`
	// Sequence is the entry's seq: zero for the ISSUANCE.
	Sequence uint64 `json:"seq"`
	// EventID is the entry's logical event ID (log method Section 8.1).
	EventID string `json:"event_id"`
	// StateHash is the hash of the state after the entry, the next
	// entry's prev_state_hash (log method Section 13.1).
	StateHash string `json:"state_hash"`
	// Index is the entry's index in the log.
	Index uint64 `json:"index"`
	// Timestamp is the entry's ts, which the next entry's may not
	// precede; zero on a head finished before heads kept it.
	Timestamp time.Time `json:"-"`
}

// chainHeadJSON is ChainHead as the store keeps it, with Timestamp as
// Unix nanoseconds like the store's other times.
type chainHeadJSON struct {
	plainChainHead
	TS int64 `json:"ts,omitempty"`
}

type plainChainHead ChainHead

// MarshalJSON implements json.Marshaler.
func (h ChainHead) MarshalJSON() ([]byte, error) {
	v := chainHeadJSON{plainChainHead: plainChainHead(h)}
	if !h.Timestamp.IsZero() {
		v.TS = h.Timestamp.UnixNano()
	}
	return json.Marshal(v)
}

// UnmarshalJSON implements json.Unmarshaler.
func (h *ChainHead) UnmarshalJSON(b []byte) error {
	var v chainHeadJSON
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	*h = ChainHead(v.plainChainHead)
	if v.TS != 0 {
		h.Timestamp = time.Unix(0, v.TS).UTC()
	}
	return nil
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
	dnsidlog.LogEventIssuance:    dnsidlog.AgentStateActive,
	dnsidlog.LogEventKeyRotation: dnsidlog.AgentStateActive,
	dnsidlog.LogEventRevocation:  dnsidlog.AgentStateRevoked,
	dnsidlog.LogEventRetirement:  dnsidlog.AgentStateRetired,
}

// link is the head the agent has once e is finished, Index aside. The
// state hash is of the state e implies, whatever state the agent is in,
// so a REVOCATION queued behind an ISSUANCE chains to its ACTIVE hash; its
// key is a KEY_ROTATION's new_thumb and the agent's key otherwise. It also
// returns e's predecessor's event ID.
func (r *Registry) link(agent *Agent, e *PendingEntry) (head ChainHead, prev string, err error) {
	state, ok := impliedStates[e.Type]
	if !ok {
		return ChainHead{}, "", fmt.Errorf("registry: no finish for a %s entry", e.Type)
	}
	id, seq, prev, err := entryChain(e.Entry)
	if err != nil {
		return ChainHead{}, "", err
	}
	event, err := entryEvent(e.Entry)
	if err != nil {
		return ChainHead{}, "", err
	}
	key := agent.OperationalKey.thumbprint()
	if e.Type == dnsidlog.LogEventKeyRotation {
		key = event.NewOperationalThumbprint
	}
	hash := stateHash(agent.FQDN, string(state), r.signer.PublicJWK().thumbprint(), key)
	return ChainHead{Type: e.Type, Sequence: seq, EventID: id, StateHash: hash, Timestamp: event.Timestamp.UTC()}, prev, nil
}

// errUnprepared reports an event dnsid-go refuses to prepare.
var errUnprepared = errors.New("registry: dnsid-go cannot prepare the entry")

// chainSuccessor prepares event as the next entry of the agent's stream,
// chained to tail, with the client of that stream. It returns
// errUnprepared wrapped when dnsid-go refuses the event.
func (r *Registry) chainSuccessor(agent *Agent, tail ChainHead, event dnsidlog.LogEvent) (*c2sptlog.PreparedEvent, *c2sptlog.Client, error) {
	client, err := c2sptlog.New(r.streamReference(agent).String())
	if err != nil {
		return nil, nil, fmt.Errorf("registry: log reference of %s: %w", agent.FQDN, err)
	}
	chain := c2sptlog.Chain{Sequence: tail.Sequence + 1, PreviousEventID: tail.EventID, PreviousStateHash: tail.StateHash}
	prepared, err := client.PrepareEventWithChain(event, chain)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: the %s entry of %s: %w", errUnprepared, event.Type, agent.FQDN, err)
	}
	return prepared, client, nil
}

// signSuccessor builds event as the next entry of the agent's stream,
// chained to tail, and signs it with the entity key alone. It sets the
// signature through the event's fields because dnsid-go's
// SignPreparedEvent needs the stream's history to find the entity key.
func (r *Registry) signSuccessor(agent *Agent, tail ChainHead, event dnsidlog.LogEvent) ([]byte, error) {
	unsigned, client, err := r.chainSuccessor(agent, tail, event)
	if err != nil {
		return nil, err
	}
	sig, err := r.signer.Sign(unsigned.SignedBytes())
	if err != nil {
		return nil, fmt.Errorf("registry: signing the %s entry of %s: %w", event.Type, agent.FQDN, err)
	}
	event.InitialEntityKid = r.signer.PublicJWK().KID()
	event.InitialEntitySignature = base64.RawURLEncoding.EncodeToString(sig)
	chain := c2sptlog.Chain{Sequence: tail.Sequence + 1, PreviousEventID: tail.EventID, PreviousStateHash: tail.StateHash}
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
