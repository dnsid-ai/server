package registry

import "time"

// Challenge is the nonce a registering agent signs with its operational
// key to prove it holds the key. The registry issues one as the agent
// enters PROVISIONING and keeps it once the agent has answered, so it
// lives on the agent (Agent.Challenge) and an agent has at most one.
type Challenge struct {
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
