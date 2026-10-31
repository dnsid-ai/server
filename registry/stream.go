package registry

import "github.com/dnsid-ai/dnsid-go/log/c2sptlog"

// streamReference is the agent's log reference: the log's scope and
// prefix and the agent's stream. It needs a log and a stream.
func (r *Registry) streamReference(agent *Agent) c2sptlog.Reference {
	return c2sptlog.Reference{Scope: r.tlog.Scope(), LogPrefix: r.tlog.Prefix(), StreamID: agent.StreamID}
}
