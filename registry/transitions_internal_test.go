package registry

import (
	"maps"
	"slices"
	"testing"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

// TestTransitionTableCoversEveryState checks that the table is keyed by
// exactly dnsid-go's six states, so a state the SDK adds or renames fails
// here.
func TestTransitionTableCoversEveryState(t *testing.T) {
	want := dnsidlog.AgentStates()
	slices.Sort(want)
	got := slices.Sorted(maps.Keys(transitions))
	if !slices.Equal(got, want) {
		t.Errorf("transition table states = %v, want %v", got, want)
	}
}
