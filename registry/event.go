// Copyright 2026 Known Systems AI, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package registry

import (
	"context"
	"log/slog"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

// EventType names what a transition was, in the specification's state
// names.
type EventType string

// The event types a transition of this registry can have.
const (
	// EventCreated is the registration: PENDING to PROVISIONING, with
	// nothing written to DNS.
	EventCreated EventType = "CREATED"
	// EventActive is activation: the agent entered ACTIVE.
	EventActive EventType = "ACTIVE"
	// EventRevoked is a revocation, from any state that is not terminal.
	EventRevoked EventType = "REVOKED"
	// EventRetired is a retirement from ACTIVE.
	EventRetired EventType = "RETIRED"
)

// Event describes one transition of an agent: the state it left, the
// state it entered and when. The registry hands it to the EventSink once
// the transition has committed and keeps no copy (ADR 0006).
type Event struct {
	// FQDN is the agent that moved.
	FQDN string

	// From and To are the spec states the transition left and entered.
	From, To dnsidlog.AgentState

	// At is when the transition happened: the agent's LastTransitionAt
	// as it was set.
	At time.Time

	// RevocationReason is the specification's reason code when To is
	// REVOKED, and empty otherwise.
	RevocationReason string
}

// Type is the event's type: CREATED for the registration, and ACTIVE,
// REVOKED or RETIRED by the state entered otherwise.
func (e Event) Type() EventType {
	switch {
	case e.From == dnsidlog.AgentStatePending && e.To == dnsidlog.AgentStateProvisioning:
		return EventCreated
	case e.To == dnsidlog.AgentStateActive:
		return EventActive
	case e.To == dnsidlog.AgentStateRevoked:
		return EventRevoked
	case e.To == dnsidlog.AgentStateRetired:
		return EventRetired
	default:
		// The transition table allows no other move; the state names it.
		return EventType(e.To)
	}
}

// LogEventType is the transparency log entry the transition calls for:
// ISSUANCE on entering ACTIVE, REVOCATION on entering REVOKED and
// RETIREMENT on entering RETIRED. It is empty for a transition with no
// entry, such as registration.
func (e Event) LogEventType() dnsidlog.LogEventType {
	switch e.To {
	case dnsidlog.AgentStateActive:
		return dnsidlog.LogEventIssuance
	case dnsidlog.AgentStateRevoked:
		return dnsidlog.LogEventRevocation
	case dnsidlog.AgentStateRetired:
		return dnsidlog.LogEventRetirement
	default:
		return ""
	}
}

// EventSink receives an event for every transition, registration
// included, after the store transaction that made it has committed. It
// is a replaceable part: the log plugin writes each event to the
// server's log, and nil means none. The registry stores no events.
type EventSink interface {
	// Emit is called once per committed transition, on the request that
	// made it; for any transition but CREATED the registry still holds the
	// agent, so Emit must not write for it. It returns quickly and reports
	// its own failures: the transition has happened whatever Emit does. It
	// can be called from several goroutines at once, and two transitions of
	// one agent can reach it in either order; an event is lost if the
	// process stops between the commit and the call.
	Emit(ctx context.Context, e Event)
}

// eventFor is the event of the agent's move from the state from into the
// state it is in now.
func eventFor(agent *Agent, from dnsidlog.AgentState) Event {
	e := Event{FQDN: agent.FQDN, From: from, To: agent.State, At: agent.LastTransitionAt}
	if agent.State == dnsidlog.AgentStateRevoked {
		e.RevocationReason = agent.RevocationReason
	}
	return e
}

// emit hands e to the sink, if there is one.
func (r *Registry) emit(ctx context.Context, e Event) {
	if r.events != nil {
		r.events.Emit(ctx, e)
	}
}

// LogEventsConfig is the log plugin's block of the configuration file
// (ADR 0003). It has no settings.
type LogEventsConfig struct{}

// LogEventSink is the EventSink that writes one line per event to a
// logger, the server's own by default.
type LogEventSink struct {
	logger *slog.Logger
}

// NewLogEventSink returns a sink writing to logger; nil means
// slog.Default.
func NewLogEventSink(logger *slog.Logger) *LogEventSink {
	if logger == nil {
		logger = slog.Default()
	}
	return &LogEventSink{logger: logger}
}

// ApplyLogger sets the logger the sink writes to.
func (s *LogEventSink) ApplyLogger(logger *slog.Logger) { s.logger = logger }

// Emit writes the event as one line: its type, the agent, the two
// states, the time in RFC 3339, and the reason and log entry type when
// the transition has them.
func (s *LogEventSink) Emit(ctx context.Context, e Event) {
	attrs := []any{"agent", e.FQDN, "from", e.From, "to", e.To, "at", e.At.UTC().Format(time.RFC3339Nano)}
	if e.RevocationReason != "" {
		attrs = append(attrs, "reason", e.RevocationReason)
	}
	if t := e.LogEventType(); t != "" {
		attrs = append(attrs, "log_entry", t)
	}
	s.logger.InfoContext(ctx, "event "+string(e.Type()), attrs...)
}
