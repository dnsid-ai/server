package registry

import "time"

// Challenge is the nonce a registering agent must sign with its
// operational key to prove possession of it. The registry issues one when
// the agent enters PROVISIONING and consumes it when the agent answers;
// an agent has at most one outstanding challenge.
type Challenge struct {
	// FQDN is the agent the challenge belongs to.
	FQDN string
	// Nonce is the value to sign, as the agent receives it: base64url
	// text with no padding. The signature covers exactly these bytes.
	Nonce string
	// IssuedAt is when the challenge was issued.
	IssuedAt time.Time
	// ExpiresAt is when the challenge stops being answerable.
	ExpiresAt time.Time
}

// Expired reports whether the challenge can no longer be answered at now.
func (c *Challenge) Expired(now time.Time) bool { return !now.Before(c.ExpiresAt) }
