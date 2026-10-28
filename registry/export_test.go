package registry

import (
	"context"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

// SetResumeTimeout shortens r's resume timeout for a test.
func SetResumeTimeout(r *Registry, d time.Duration) { r.resumeTimeout = d }

// SettlePending runs r's settling of fqdn's pending entry before a call
// that appends an entry of type typ.
func SettlePending(ctx context.Context, r *Registry, fqdn string, typ dnsidlog.LogEventType) (bool, error) {
	return r.settlePending(ctx, fqdn, typ)
}
