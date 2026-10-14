package registry

import (
	"errors"
	"testing"
)

// allowed is every transition the table permits. Everything else, over the
// cross product of the states, must be refused.
var allowed = []struct {
	name     string
	from, to State
}{
	{"pending provisions", StatePending, StateProvisioning},
	{"provisioning verifies", StateProvisioning, StateVerifying},
	{"verifying activates", StateVerifying, StateActive},
	{"active retires", StateActive, StateRetired},
	{"pending revokes", StatePending, StateRevoked},
	{"provisioning revokes", StateProvisioning, StateRevoked},
	{"verifying revokes", StateVerifying, StateRevoked},
	{"active revokes", StateActive, StateRevoked},
}

func isAllowed(from, to State) bool {
	for _, tc := range allowed {
		if tc.from == from && tc.to == to {
			return true
		}
	}
	return false
}

func TestCanTransitionAllowed(t *testing.T) {
	for _, tc := range allowed {
		t.Run(tc.name, func(t *testing.T) {
			if !CanTransition(tc.from, tc.to) {
				t.Errorf("CanTransition(%s, %s) = false, want true", tc.from, tc.to)
			}
		})
	}
}

func TestCanTransitionRefused(t *testing.T) {
	refused := 0
	for _, from := range States() {
		for _, to := range States() {
			if isAllowed(from, to) {
				continue
			}
			refused++
			t.Run(string(from)+" to "+string(to), func(t *testing.T) {
				if CanTransition(from, to) {
					t.Errorf("CanTransition(%s, %s) = true, want false", from, to)
				}
			})
		}
	}
	if want := len(States())*len(States()) - len(allowed); refused != want {
		t.Errorf("checked %d refused transitions, want %d", refused, want)
	}
}

func TestCanTransitionUnknownState(t *testing.T) {
	for _, s := range States() {
		if CanTransition("BOGUS", s) {
			t.Errorf("CanTransition(BOGUS, %s) = true, want false", s)
		}
		if CanTransition(s, "BOGUS") {
			t.Errorf("CanTransition(%s, BOGUS) = true, want false", s)
		}
	}
}

func TestStateTerminal(t *testing.T) {
	tests := []struct {
		state State
		want  bool
	}{
		{StatePending, false},
		{StateProvisioning, false},
		{StateVerifying, false},
		{StateActive, false},
		{StateRetired, true},
		{StateRevoked, true},
		{"BOGUS", false},
	}
	for _, tc := range tests {
		t.Run(string(tc.state), func(t *testing.T) {
			if got := tc.state.Terminal(); got != tc.want {
				t.Errorf("%s.Terminal() = %v, want %v", tc.state, got, tc.want)
			}
		})
	}
}

func TestStateValid(t *testing.T) {
	for _, s := range States() {
		if !s.Valid() {
			t.Errorf("%s.Valid() = false, want true", s)
		}
	}
	for _, s := range []State{"", "BOGUS", "active"} {
		if s.Valid() {
			t.Errorf("%q.Valid() = true, want false", s)
		}
	}
}

func TestEveryNonTerminalStateRevokes(t *testing.T) {
	for _, s := range States() {
		if got, want := CanTransition(s, StateRevoked), !s.Terminal(); got != want {
			t.Errorf("CanTransition(%s, REVOKED) = %v, want %v", s, got, want)
		}
	}
}

func TestRevocationReasonValid(t *testing.T) {
	for _, r := range RevocationReasons() {
		if !r.Valid() {
			t.Errorf("%s.Valid() = false, want true", r)
		}
	}
	for _, r := range []RevocationReason{"", "KEYCOMPROMISE", "key_compromise", "owner_request", "bogus"} {
		if r.Valid() {
			t.Errorf("%q.Valid() = true, want false", r)
		}
	}
}

func TestTransitionErrorMessage(t *testing.T) {
	var err error = &TransitionError{From: StateRetired, To: StateActive}
	if got, want := err.Error(), "registry: transition RETIRED to ACTIVE refused"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
	var te *TransitionError
	if !errors.As(err, &te) {
		t.Error("errors.As(*TransitionError) = false, want true")
	}
}
