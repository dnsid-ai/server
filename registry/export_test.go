package registry

import "time"

// SetResumeTimeout shortens r's resume timeout for a test, and the log
// writer's interval to a tenth of it so a batch is written within it.
func SetResumeTimeout(r *Registry, d time.Duration) {
	r.resumeTimeout, r.writer.interval = d, d/10
}
