package registry

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"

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

// agentStateHash is the hash of the agent's state as it is: its name,
// its spec state, and the entity's and its operational key's thumbprints.
func (r *Registry) agentStateHash(a *Agent) string {
	return stateHash(a.FQDN, string(a.State), r.signer.PublicJWK().thumbprint(), a.OperationalKey.thumbprint())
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

// signSuccessor builds event as the next entry of the agent's stream,
// chained to its head, and signs it with the entity key alone: the
// entries the registry ends a stream with, REVOCATION and RETIREMENT.
// dnsid-go's SignPreparedEvent would read the stream's history for the
// entity key, so the signature over the signed bytes is placed through
// the event's own fields instead.
func (r *Registry) signSuccessor(agent *Agent, event dnsidlog.LogEvent) ([]byte, error) {
	client, err := c2sptlog.New(r.streamReference(agent).String())
	if err != nil {
		return nil, fmt.Errorf("registry: log reference of %s: %w", agent.FQDN, err)
	}
	head := agent.Head
	chain := c2sptlog.Chain{Sequence: head.Sequence + 1, PreviousEventID: head.EventID, PreviousStateHash: head.StateHash}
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
