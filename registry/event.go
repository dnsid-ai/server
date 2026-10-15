package registry

import (
	"context"
	"slices"
	"time"
)

// EventType names what a lifecycle event records. The draft's five
// lifecycle event types are here under the names its log carries, which
// dnsid-go's log package names too; a test checks they agree. One more,
// EventRegistration, is this registry's own audit event for the move into
// PROVISIONING, which the draft has no event for; it is never written to
// the transparency log.
type EventType string

// The event types.
const (
	// EventRegistration records PENDING to PROVISIONING: the agent was
	// registered and its challenge issued. Registry-only.
	EventRegistration EventType = "REGISTRATION"
	// EventIssuance records the agent reaching ACTIVE: the challenge was
	// answered and the operational key is bound to the name.
	EventIssuance EventType = "ISSUANCE"
	// EventKeyRotation records a change of operational key (slice 8).
	EventKeyRotation EventType = "KEY_ROTATION"
	// EventRevocation records the move to REVOKED, with a reason.
	EventRevocation EventType = "REVOCATION"
	// EventRetirement records the move to RETIRED.
	EventRetirement EventType = "RETIREMENT"
	// EventMigration records the lifecycle stream moving to another log.
	// Nothing here appends it yet.
	EventMigration EventType = "MIGRATION"
)

var eventTypes = []EventType{EventRegistration, EventIssuance, EventKeyRotation, EventRevocation, EventRetirement, EventMigration}

// EventTypes returns every event type, the registry's own first and then
// the draft's in the order the draft lists them.
func EventTypes() []EventType { return slices.Clone(eventTypes) }

func (t EventType) String() string { return string(t) }

// Valid reports whether t is one of the event types.
func (t EventType) Valid() bool { return slices.Contains(eventTypes, t) }

// Event is one entry in an agent's lifecycle history: a transition the
// registry made and what it recorded about it. The registry appends one
// in the same transaction as every transition, so the history and the
// state never disagree.
type Event struct {
	// Seq orders events across the whole store. The Store assigns it on
	// AppendEvent, strictly increasing, and it is the cursor a page of
	// events is read from. Zero until appended.
	Seq int64
	// FQDN is the agent the event belongs to.
	FQDN string
	// Type is what happened.
	Type EventType
	// From and To are the states the transition moved between.
	From State
	To   State
	// Reason is the REVOCATION reason code of an EventRevocation and
	// empty otherwise.
	Reason RevocationReason
	// Actor is who asked for the transition, as the caller named them: a
	// principal's name, or the agent's own name when it answered its
	// challenge. Empty when nobody is named.
	Actor string
	// At is when the transition happened, the agent's LastTransitionAt.
	At time.Time
}

// Observer is told of every event the registry records, after the
// transaction that recorded it has committed. The registry is its only
// consumer; nil means no one is told. It is the hook for anything that
// must follow a transition outside the store, such as publishing or
// withdrawing the agent's record (step 4.4). It is called on the
// request's goroutine, so it should not block for long, and it owns its
// own failures: the transition has already committed when it runs.
type Observer interface {
	Observe(ctx context.Context, agent *Agent, event *Event)
}
