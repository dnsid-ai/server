package conformance

import (
	"testing"
	"time"
)

// SetAcceptedWithin bounds the poll for an accepted entry at d until the
// test ends, so a stub that never accepts fails fast.
func SetAcceptedWithin(t testing.TB, d time.Duration) {
	before := acceptedWithin
	acceptedWithin = d
	t.Cleanup(func() { acceptedWithin = before })
}
