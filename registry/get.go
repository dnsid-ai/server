package registry

import (
	"context"
	"fmt"
	"slices"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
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
// entry its chain head names, and the entries the journal holds after it.
type AgentStatus struct {
	Agent *Agent
	// Head is the last entry the registry finished, nil before the
	// agent's ISSUANCE is in the log.
	Head *LogPosition
	// Pending is the agent's queue in the journal, in sequence order.
	Pending []PendingPosition
}

// LogPosition is a finished entry's place in the log.
type LogPosition struct {
	Type  dnsidlog.LogEventType
	Index uint64
	// LogRef is the final event reference, <lr>@<index>.
	LogRef string
}

// PendingPosition is an entry the journal holds: submitted, not yet
// finished.
type PendingPosition struct {
	Type dnsidlog.LogEventType
	// EntryHash is the SHA-256 of the entry's exact bytes, in hex.
	EntryHash string
}

// Cancelled reports a REVOKED agent whose ISSUANCE was never journaled:
// no chain head and nothing queued.
func (s *AgentStatus) Cancelled() bool {
	return s.Agent.State == dnsidlog.AgentStateRevoked && s.Head == nil && len(s.Pending) == 0
}

// Status returns the agent named fqdn with where its stream stands, for
// the status route. It returns Get's errors and the journal's.
func (r *Registry) Status(ctx context.Context, fqdn string) (*AgentStatus, error) {
	agent, err := r.Get(ctx, fqdn)
	if err != nil {
		return nil, err
	}
	queue, err := r.journal.Pending(ctx, agent.FQDN)
	if err != nil {
		return nil, err
	}
	if agent, err = r.headSince(ctx, agent, issuanceQueued(queue)); err != nil {
		return nil, err
	}
	return r.agentStatus(agent, queue), nil
}

// agentStatus is the status of agent with queue, its rows in the journal.
// A row its head already covers, finished but not yet removed, is left
// out, so the head and the queue never name the same entry.
func (r *Registry) agentStatus(agent *Agent, queue []*PendingEntry) *AgentStatus {
	status := &AgentStatus{Agent: agent}
	if h := agent.Head; h != nil {
		status.Head = &LogPosition{Type: h.Type, Index: h.Index, LogRef: string(r.streamReference(agent).FinalEventRef(h.Index))}
	}
	for _, e := range queue {
		if agent.Head != nil && e.Sequence <= agent.Head.Sequence {
			continue
		}
		status.Pending = append(status.Pending, PendingPosition{Type: e.Type, EntryHash: hashHex(e.Entry)})
	}
	return status
}

// headSince returns agent read again when it had no head and no queued
// ISSUANCE, and has a head now: its ISSUANCE finished after it was read,
// since a finish stores the head before its row leaves the journal.
// Otherwise it returns agent, whose state the caller decides from; once
// REVOKED, an agent cannot gain an ISSUANCE.
func (r *Registry) headSince(ctx context.Context, agent *Agent, issuing bool) (*Agent, error) {
	if agent.Head != nil || issuing {
		return agent, nil
	}
	again, err := r.store.GetAgent(ctx, agent.FQDN)
	if err != nil {
		return nil, err
	}
	if again.Head == nil {
		return agent, nil
	}
	return again, nil
}

// issuanceQueued reports whether queue holds an ISSUANCE.
func issuanceQueued(queue []*PendingEntry) bool {
	return slices.ContainsFunc(queue, func(e *PendingEntry) bool { return e.Type == dnsidlog.LogEventIssuance })
}
