package registry

import (
	"errors"
	"time"
)

// ErrChallengeExists reports a CreateChallenge for an agent that already
// has one outstanding.
var ErrChallengeExists = errors.New("registry: challenge exists")

// ErrChallengeNotFound reports a GetChallenge for an agent with no
// outstanding challenge, or a ConsumeChallenge whose nonce is not the one
// outstanding, which is also what a second consume of the same nonce
// gets.
var ErrChallengeNotFound = errors.New("registry: challenge not found")

// Challenge is the nonce a registering agent signs with its operational
// key to prove it holds the key. The registry issues one when the agent
// enters PROVISIONING and consumes it when the agent answers, so a nonce
// is answered at most once. An agent has at most one outstanding
// challenge.
type Challenge struct {
	// FQDN is the agent the challenge was issued to.
	FQDN string
	// Nonce is the value to sign, as the agent receives it: base64url text
	// without padding. The signature covers exactly these bytes.
	Nonce string
	// ExpiresAt is when the challenge stops being answerable.
	ExpiresAt time.Time
}

// Expired reports whether the challenge can no longer be answered at now.
func (c *Challenge) Expired(now time.Time) bool {
	return !now.Before(c.ExpiresAt)
}
