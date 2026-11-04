package conformance

import (
	"testing"
	"time"
)

// SetHeadWithin bounds the poll for the chain head at d until the
// test ends, so a stub that never accepts fails fast.
func SetHeadWithin(t testing.TB, d time.Duration) {
	before := headWithin
	headWithin = d
	t.Cleanup(func() { headWithin = before })
}
