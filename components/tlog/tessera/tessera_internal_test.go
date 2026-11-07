package tessera

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSignerRefusesAfterClose: tessera's checkpoint publisher outlives
// Close, so the log key signs nothing once the log is closed.
func TestSignerRefusesAfterClose(t *testing.T) {
	ctx := context.Background()
	l, err := Open(ctx, Options{Dir: t.TempDir(), Prefix: "https://registry.example.test/tlog", Scope: "public"})
	require.NoError(t, err)
	_, err = l.signer.Sign([]byte("checkpoint\n"))
	require.NoError(t, err, "an open log signs")

	require.NoError(t, l.Close(ctx))
	_, err = l.signer.Sign([]byte("checkpoint\n"))
	assert.ErrorIs(t, err, errClosed)
}
