package registry

import (
	"testing"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAgentStatusLeavesOutFinishedRows: a row the head already covers,
// kept while DNS catches up, is not reported as pending beside the head.
func TestAgentStatusLeavesOutFinishedRows(t *testing.T) {
	const fqdn = "alice.agents.example.test"
	r, _, store := transitionRegistry(t)
	agent := store.agents[fqdn]
	agent.Head = &ChainHead{Type: dnsidlog.LogEventIssuance, Sequence: 0, Index: 7}
	queue := []*PendingEntry{
		{FQDN: fqdn, Sequence: 0, Type: dnsidlog.LogEventIssuance, Entry: []byte("issuance")},
		{FQDN: fqdn, Sequence: 1, Type: dnsidlog.LogEventRevocation, Entry: []byte("revocation")},
	}
	status := r.agentStatus(agent, queue)
	require.NotNil(t, status.Head)
	assert.Equal(t, LogPosition{Type: dnsidlog.LogEventIssuance, Index: 7, LogRef: string(r.streamReference(agent).FinalEventRef(7))}, *status.Head)
	assert.Equal(t, []PendingPosition{{Type: dnsidlog.LogEventRevocation, EntryHash: hashHex([]byte("revocation"))}}, status.Pending)
	assert.False(t, status.Cancelled())
}
