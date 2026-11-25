// Copyright 2026 Known Systems AI, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package registry

import "net/url"

// The paths of the spec surface on the hosts that serve them. They are
// this server's choice, not the draft's: the operational key on the
// agent's name, the entity key on the entity's host, the status document
// and the log on the external URL.
const (
	OperationalKeyPath = "/.well-known/jwks.json"
	EntityKeyPath      = "/.well-known/dnsid/entity.jwks"
	StatusDocumentPath = "/.well-known/dnsid/status/"
	LogPath            = "/tlog"
)

// Publication is what an agent's record carries, derived from the
// agent and the registry's configuration: the hosts the draft names by
// URL in the record and the entity that answers for the agent.
type Publication struct {
	// GovernanceID is the record's gi: the accountable entity.
	GovernanceID string
	// EntityKeyURL is the record's ek: the entity key document on the
	// entity's host.
	EntityKeyURL string
	// OperationalKeyURL is the record's ku: the operational key document
	// on the agent's own name.
	OperationalKeyURL string
	// StatusURL is the record's su: the status document on the external URL.
	StatusURL string
	// LogRef is the record's lr: the agent's stream in the registry's
	// log, c2sp-tlog:<scope>:<prefix>#<stream>.
	LogRef string
	// CapabilitiesURL is the record's cu, empty when the agent gave none.
	CapabilitiesURL string
}

// Publication returns what the agent's record carries. The entity key is one
// for the whole registry, so gi and ek do not depend on the agent's zone;
// ku is on the agent's name, su and lr on the external URL.
func (r *Registry) Publication(agent *Agent) Publication {
	return Publication{
		GovernanceID:      r.entity,
		EntityKeyURL:      "https://" + r.entity + EntityKeyPath,
		OperationalKeyURL: "https://" + agent.FQDN + OperationalKeyPath,
		StatusURL:         r.externalURL + StatusDocumentPath + url.PathEscape(agent.FQDN),
		LogRef:            r.logRef(agent),
		CapabilitiesURL:   agent.CapabilitiesURL,
	}
}

// logRef is the agent's lr: the full reference to its stream in the
// registry's log.
func (r *Registry) logRef(agent *Agent) string {
	return r.streamReference(agent).String()
}
