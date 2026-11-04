package registry

import (
	"context"
	"time"
)

// SetResumeTimeout shortens r's resume timeout for a test.
func SetResumeTimeout(r *Registry, d time.Duration) { r.resumeTimeout = d }

// DropAcknowledged makes r drop every acknowledged name, as a full channel
// does.
func DropAcknowledged(r *Registry) { r.acknowledged = make(chan string) }

// Acknowledged is r's channel of acknowledged names, which Run reads.
func Acknowledged(r *Registry) <-chan string { return r.acknowledged }

// ResumeAcknowledged is what Run does with one acknowledged name.
func ResumeAcknowledged(ctx context.Context, r *Registry, fqdn string) (pending bool, err error) {
	return r.resumeAcknowledged(ctx, fqdn)
}

// ResumeNext takes the next acknowledged name and does what Run does with
// it.
func ResumeNext(ctx context.Context, r *Registry) (pending bool, err error) {
	return r.resumeAcknowledged(ctx, <-r.acknowledged)
}

// IssuanceHead is the head an ISSUANCE read back from the log leaves,
// built from the keys the entry names.
func IssuanceHead(fqdn string, l LoggedEntry) (*ChainHead, error) { return issuanceHead(fqdn, l) }

// PrepareIssuance is the ISSUANCE entry Create checks it can sign: the
// agent's, timestamped at.
func PrepareIssuance(ctx context.Context, r *Registry, agent *Agent, at time.Time) ([]byte, error) {
	return r.prepareIssuance(ctx, agent, at)
}
