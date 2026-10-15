package registry

import (
	"slices"
	"testing"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

// The table is keyed by exactly dnsid-go's six states, so a state the SDK
// adds or renames cannot go unnoticed here.
func TestTransitionTableCoversEveryState(t *testing.T) {
	want := dnsidlog.AgentStates()
	got := make([]dnsidlog.AgentState, 0, len(transitions))
	for s := range transitions {
		got = append(got, s)
	}
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("transition table states = %v, want %v", got, want)
	}
}
