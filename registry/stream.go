package registry

import (
	"fmt"

	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
)

// assignStream gives an agent from before streams one, so its next
// published record carries a full log reference.
func assignStream(agent *Agent) error {
	if agent.StreamID != "" {
		return nil
	}
	id, err := c2sptlog.GenerateStreamID()
	if err != nil {
		return fmt.Errorf("registry: %w", err)
	}
	agent.StreamID = id
	return nil
}

// streamReference is the agent's log reference: the log's scope and
// prefix and the agent's stream. It needs a log and a stream.
func (r *Registry) streamReference(agent *Agent) c2sptlog.Reference {
	return c2sptlog.Reference{Scope: r.tlog.Scope(), LogPrefix: r.tlog.Prefix(), StreamID: agent.StreamID}
}
