package registry

import (
	"testing"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/stretchr/testify/assert"
)

// TestLogEventTypeForEveryTransition walks the transition table: entering
// ACTIVE is ISSUANCE, REVOKED is REVOCATION, RETIRED is RETIREMENT, and
// the registration has no entry.
func TestLogEventTypeForEveryTransition(t *testing.T) {
	want := map[dnsidlog.AgentState]dnsidlog.LogEventType{
		dnsidlog.AgentStateActive:  dnsidlog.LogEventIssuance,
		dnsidlog.AgentStateRevoked: dnsidlog.LogEventRevocation,
		dnsidlog.AgentStateRetired: dnsidlog.LogEventRetirement,
	}
	moves := 0
	for from, tos := range transitions {
		for _, to := range tos {
			moves++
			e := &Event{FQDN: "alice.agents.example.test", From: from, To: to}
			assert.Equalf(t, want[to], e.LogEventType(), "%s to %s", from, to)
		}
	}
	assert.Equal(t, 6, moves, "every move the table allows was covered")
	none := &Event{From: dnsidlog.AgentStatePending, To: dnsidlog.AgentStateProvisioning}
	assert.Empty(t, none.LogEventType(), "the registration appends no log entry")
}
