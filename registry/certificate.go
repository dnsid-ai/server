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

import (
	"context"
	"errors"
	"net"
	"strings"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

// AllowsCertificate reports whether the certificate manager may request a
// certificate for name (ADR 0010): an ACTIVE agent's name or a fixed host,
// the entity or the host of the external URL. It returns an error only
// when the store cannot answer.
func (r *Registry) AllowsCertificate(ctx context.Context, name string) (bool, error) {
	if ip := net.ParseIP(name); ip != nil {
		return ip.Equal(net.ParseIP(r.address.value)), nil
	}
	if strings.EqualFold(strings.TrimSuffix(name, "."), strings.TrimSuffix(r.address.value, ".")) {
		return true, nil
	}
	if fqdn, err := dnsid.NormalizeFQDN(name); err == nil && fqdn == r.entity {
		return true, nil
	}
	agent, err := r.Get(ctx, name)
	switch {
	case errors.Is(err, ErrAgentNotFound), errors.Is(err, ErrInvalidDomain):
		return false, nil
	case err != nil:
		return false, err
	}
	return agent.State == dnsidlog.AgentStateActive, nil
}
