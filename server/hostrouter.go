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

package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"

	dnsid "github.com/dnsid-ai/dnsid-go"

	"github.com/dnsid-ai/server/registry"
)

// hostRouter routes on the request's Host: a registered agent's name
// reaches the agent handler with the agent in the context, and every
// other host reaches the API. Every DNS name is looked up, since without
// a zone list nothing tells a name under a zone from any other host. A
// failed lookup is 500 rather than the API, whose answer could be wrong
// for the host.
type hostRouter struct {
	registry *registry.Registry
	codes    ErrorCodes
	api      http.Handler
	agent    http.Handler
}

func (h *hostRouter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	name, ok := hostName(r.Host)
	if !ok {
		h.api.ServeHTTP(w, r)
		return
	}
	agent, err := h.registry.Get(r.Context(), name)
	switch {
	case err == nil:
		on := r.WithContext(withAgent(r.Context(), agent))
		h.agent.ServeHTTP(w, on)
		r.Pattern = on.Pattern
	case errors.Is(err, registry.ErrAgentNotFound):
		h.api.ServeHTTP(w, r)
	default:
		h.codes.responseError(w, r, err)
	}
}

// hostName returns the request's Host as a normalised DNS name, and
// false for a host that cannot be an agent's: empty, an IP literal, or
// not a DNS name.
func hostName(host string) (string, bool) {
	host = stripPort(host)
	if host == "" || net.ParseIP(host) != nil {
		return "", false
	}
	name, err := dnsid.NormalizeFQDN(host)
	if err != nil {
		return "", false
	}
	return name, true
}

// stripPort returns host without its port, and an IPv6 literal without
// its brackets.
func stripPort(host string) string {
	if name, _, err := net.SplitHostPort(host); err == nil {
		return name
	}
	return strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
}

// agentKey is the context key the host router stores the agent under.
type agentKey struct{}

// withAgent returns a context carrying agent for agentFrom.
func withAgent(ctx context.Context, agent *registry.Agent) context.Context {
	return context.WithValue(ctx, agentKey{}, agent)
}

// agentFrom returns the agent whose host the request came in on. ok is
// false on the API.
func agentFrom(ctx context.Context) (agent *registry.Agent, ok bool) {
	agent, ok = ctx.Value(agentKey{}).(*registry.Agent)
	return agent, ok
}

// newAgentMux returns the mux for requests on an agent's host, where the
// agent's documents are served without a principal, and every other
// path answers 404 in the error shape. A document is registered without
// a method and answers 405 itself, since with a method in the pattern
// the catch-all would call a POST a missing document.
func (s *server) newAgentMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc(registry.OperationalKeyPath, s.operationalKeyDocument)
	mux.HandleFunc("/", s.noDocument)
	return mux
}

// noDocument answers a path on an agent's host that serves nothing.
func (s *server) noDocument(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if agent, ok := agentFrom(r.Context()); ok {
		host = agent.FQDN
	}
	writeJSON(w, http.StatusNotFound, s.codes.body(keyNotFound, fmt.Sprintf("no such document on %s", host)))
}
