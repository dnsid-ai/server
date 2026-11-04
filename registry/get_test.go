package registry_test

import (
	"context"
	"testing"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/registry"
)

// TestGet reads an agent back through the lifecycle, under any spelling
// of its name.
func TestGet(t *testing.T) {
	store := memoryStore(t)
	r := newRegistry(t, store, registry.Options{})
	key, _ := publicJWK(t)
	created, err := r.Create(context.Background(), registry.CreateRequest{Domain: "alice.agents.example.test", Name: "Alice", OperationalKey: key})
	require.NoError(t, err)

	agent, err := r.Get(context.Background(), "Alice.Agents.Example.Test.")
	require.NoError(t, err)
	assert.Equal(t, created.FQDN, agent.FQDN, "the name is normalised before the lookup")
	assert.Equal(t, dnsidlog.AgentStateProvisioning, agent.State)
	assert.Equal(t, "Alice", agent.Name)
	assert.WithinDuration(t, t0, agent.CreatedAt, 0)

	// Move the agent on by hand, as step 5.3's activation will.
	require.NoError(t, agent.Transition(dnsidlog.AgentStateActive, t1))
	require.NoError(t, store.UpdateAgent(context.Background(), agent))

	agent, err = r.Get(context.Background(), "alice.agents.example.test")
	require.NoError(t, err)
	assert.Equal(t, dnsidlog.AgentStateActive, agent.State)
	assert.WithinDuration(t, t0, agent.CreatedAt, 0, "the creation time does not move with the state")
	assert.WithinDuration(t, t1, agent.LastTransitionAt, 0)
}

func TestGetRefusals(t *testing.T) {
	store := memoryStore(t)
	r := newRegistry(t, store, registry.Options{})

	_, err := r.Get(context.Background(), "nobody.agents.example.test")
	assert.ErrorIs(t, err, registry.ErrAgentNotFound)
	_, err = r.Get(context.Background(), "not a name")
	assert.ErrorIs(t, err, registry.ErrInvalidDomain)
	_, err = r.Get(context.Background(), "")
	assert.ErrorIs(t, err, registry.ErrInvalidDomain)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = r.Get(ctx, "nobody.agents.example.test")
	assert.ErrorIs(t, err, context.Canceled)
}

// hookJournal runs after once, after the next Pending or List has read
// its rows, so the caller sees the journal as it was before after ran.
type hookJournal struct {
	registry.Journal
	after func()
}

func (j *hookJournal) fire() {
	if fn := j.after; fn != nil {
		j.after = nil
		fn()
	}
}

func (j *hookJournal) Pending(ctx context.Context, fqdn string) ([]*registry.PendingEntry, error) {
	rows, err := j.Journal.Pending(ctx, fqdn)
	j.fire()
	return rows, err
}

func (j *hookJournal) List(ctx context.Context) ([]*registry.PendingEntry, error) {
	rows, err := j.Journal.List(ctx)
	j.fire()
	return rows, err
}

// TestStatusAndListRaceSubmitAndRevoke: a submit and a revoke that land
// between a read's store and journal reads, with the log down, leave the
// agent as first read, PROVISIONING, never REVOKED with no ISSUANCE seen,
// which the routes would answer as CANCELLED.
func TestStatusAndListRaceSubmitAndRevoke(t *testing.T) {
	ctx := context.Background()
	for _, kind := range []string{"status", "list"} {
		t.Run(kind, func(t *testing.T) {
			l := &faultyLog{Log: openLog(t), lookupErr: context.DeadlineExceeded}
			j := &hookJournal{Journal: registry.NewMemoryJournal()}
			r, _, _, entry := recovering(t, l, j)
			j.after = func() {
				_, err := r.Activate(ctx, recordFQDN, entry)
				require.NoError(t, err)
				_, pending, err := r.Revoke(ctx, recordFQDN, "keyCompromise")
				require.NoError(t, err)
				require.True(t, pending, "the log is down, so both entries wait")
			}
			var agent *registry.Agent
			if kind == "status" {
				var err error
				status, err := r.Status(ctx, recordFQDN)
				require.NoError(t, err)
				agent = status.Agent
			} else {
				statuses, err := r.List(ctx, "", 10)
				require.NoError(t, err)
				require.Len(t, statuses, 1)
				agent = statuses[0].Agent
			}
			assert.Equal(t, dnsidlog.AgentStateProvisioning, agent.State)
			queue, err := j.Journal.Pending(ctx, recordFQDN)
			require.NoError(t, err)
			assert.Len(t, queue, 2, "the submit and the revoke did land")
		})
	}
}
