package registry

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
)

// Get returns the agent named fqdn. The name is normalised first, so a
// caller can spell it as it likes. It
// returns ErrInvalidDomain for a name that is not a DNS name and
// ErrAgentNotFound for one the store does not hold.
func (r *Registry) Get(ctx context.Context, fqdn string) (*Agent, error) {
	name, err := dnsid.NormalizeFQDN(fqdn)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidDomain, err)
	}
	return r.store.GetAgent(ctx, name)
}

// AgentStatus is an agent with where its stream stands in the log: the
// entry its chain head names, and the last entry the journal holds after
// it.
type AgentStatus struct {
	Agent *Agent
	// Head is the last entry the registry finished, nil before the
	// agent's ISSUANCE is in the log.
	Head *LogPosition
	// Pending is the type of the last entry queued after the head, empty
	// when there is none.
	Pending dnsidlog.LogEventType
}

// LogPosition is a finished entry's place in the log.
type LogPosition struct {
	Type  dnsidlog.LogEventType
	Index uint64
	// LogRef is the final event reference, <lr>@<index>.
	LogRef string
}

// Status returns the agent named fqdn with where its stream stands, for
// the status route. The queue is read before the agent, since a row
// leaves only after the store holds its finish. It returns Get's errors
// and the journal's.
func (r *Registry) Status(ctx context.Context, fqdn string) (*AgentStatus, error) {
	name, err := dnsid.NormalizeFQDN(fqdn)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidDomain, err)
	}
	queue, err := r.journal.Pending(ctx, name)
	if err != nil {
		return nil, err
	}
	agent, err := r.store.GetAgent(ctx, name)
	if err != nil {
		return nil, err
	}
	return r.agentStatus(agent, queue), nil
}

// closingEntry is the entry that moves an agent into each closing state.
var closingEntry = map[dnsidlog.AgentState]dnsidlog.LogEventType{
	dnsidlog.AgentStateRevoked: dnsidlog.LogEventRevocation,
	dnsidlog.AgentStateRetired: dnsidlog.LogEventRetirement,
}

// agentStatus is the status of agent with queue, its rows in sequence
// order, leaving out a row of another registration of the name that a read
// without the claim can see; a row the head covers, kept while DNS
// catches up, is not pending.
// A closed agent whose head leaves it ACTIVE has its closing entry pending
// even when queue missed the row, since that entry is journaled before the
// move.
func (r *Registry) agentStatus(agent *Agent, queue []*PendingEntry) *AgentStatus {
	queue = ownRows(agent, queue)
	status := &AgentStatus{Agent: agent}
	h := agent.Head
	if h != nil {
		status.Head = &LogPosition{Type: h.Type, Index: h.Index, LogRef: string(r.streamReference(agent).FinalEventRef(h.Index))}
	}
	switch n := len(queue); {
	case n > 0 && (h == nil || queue[n-1].Sequence > h.Sequence):
		status.Pending = queue[n-1].Type
	case h != nil && impliedStates[h.Type] == dnsidlog.AgentStateActive:
		status.Pending = closingEntry[agent.State]
	}
	return status
}

// ownRows is queue without the rows of another registration of the name,
// which a read without the claim can see.
func ownRows(agent *Agent, queue []*PendingEntry) []*PendingEntry {
	return slices.DeleteFunc(slices.Clone(queue), func(e *PendingEntry) bool {
		stream, ok := entryStream(e.Entry)
		return ok && stream != agent.StreamID
	})
}

// entryStream is the stream an entry's lr names, with ok false when the
// entry carries no lr that parses.
func entryStream(entry []byte) (string, bool) {
	var named struct {
		LR string `json:"lr"`
	}
	if err := json.Unmarshal(entry, &named); err != nil {
		return "", false
	}
	ref, err := c2sptlog.ParseReference(named.LR)
	if err != nil {
		return "", false
	}
	return ref.StreamID, true
}
