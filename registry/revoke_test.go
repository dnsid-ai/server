package registry_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/registry"
)

// activated is recovering with the agent's ISSUANCE entry submitted, so
// the agent is ACTIVE with one entry in its stream.
func activated(t *testing.T, l registry.TransparencyLog, j registry.Journal) (*registry.Registry, *recordingProvider, registry.Store) {
	t.Helper()
	r, provider, store, entry := recovering(t, l, j)
	_, _, err := r.Activate(context.Background(), recordFQDN, entry)
	require.NoError(t, err)
	return r, provider, store
}

func TestRevokeDebug(t *testing.T) {
	l := openLog(t)
	r, _, _ := activated(t, l, nil)
	_, _, err := r.Revoke(context.Background(), recordFQDN, "keyCompromise")
	require.NoError(t, err)
}
