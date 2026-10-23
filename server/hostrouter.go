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
	"github.com/dnsid-ai/server/server/generated"
)

// hostRouter routes on the request's Host: a registered agent's name
// reaches the agent handler with the agent in the context, and every
// other host reaches the API. A name under the zone that the registry
// does not hold gets 404 and a failed lookup gets 500; neither falls
// through to the API, whose answer would be wrong for the host.
type hostRouter struct {
	registry *registry.Registry
	api      http.Handler
	agent    http.Handler
}

func (h *hostRouter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	name, ok := h.agentName(r.Host)
	if !ok {
		h.api.ServeHTTP(w, r)
		return
	}
	agent, err := h.registry.Get(r.Context(), name)
	switch {
	case err == nil:
		h.agent.ServeHTTP(w, r.WithContext(withAgent(r.Context(), agent)))
	case errors.Is(err, registry.ErrAgentNotFound):
		writeJSON(w, http.StatusNotFound, noAgent(name))
	default:
		responseError(w, r, err)
	}
}

// agentName returns the request's Host as a normalised name strictly
// under the managed zone, and false for a host that is not one: empty,
// an IP literal, not a DNS name, the zone itself, or outside the zone.
func (h *hostRouter) agentName(host string) (string, bool) {
	host = stripPort(host)
	if host == "" || net.ParseIP(host) != nil {
		return "", false
	}
	name, err := dnsid.NormalizeFQDN(host)
	if err != nil {
		return "", false
	}
	zone := h.registry.Zone()
	if name == zone || !strings.HasSuffix(name, "."+zone) {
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
func newAgentMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc(operationalKeyPath, operationalKeyDocument)
	mux.HandleFunc("/", noDocument)
	return mux
}

// noDocument answers a path on an agent's host that serves nothing.
func noDocument(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if agent, ok := agentFrom(r.Context()); ok {
		host = agent.FQDN
	}
	writeJSON(w, http.StatusNotFound, generated.ErrorResponse{Error: codeNotFound, Message: fmt.Sprintf("no such document on %s", host)})
}
