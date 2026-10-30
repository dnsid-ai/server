package registry

import "time"

// SetResumeTimeout shortens r's resume timeout for a test.
func SetResumeTimeout(r *Registry, d time.Duration) { r.resumeTimeout = d }

// DropAcknowledged makes r drop every acknowledged name, as a full channel
// does.
func DropAcknowledged(r *Registry) { r.acknowledged = make(chan string) }
