package registry

import (
	"context"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

// SetResumeTimeout shortens r's resume timeout for a test.
func SetResumeTimeout(r *Registry, d time.Duration) { r.resumeTimeout = d }

// ClearPending runs r's clearing of fqdn's pending entry before a call
// that appends an entry of type typ.
func ClearPending(ctx context.Context, r *Registry, fqdn string, typ dnsidlog.LogEventType) (bool, error) {
	return r.clearPending(ctx, fqdn, typ)
}
