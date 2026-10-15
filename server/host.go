package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/dnsid-ai/server/registry"
)

// agentLookup finds a registered agent by name. The host router asks it
// about every request whose Host is not the base URL's, so a request for an
// agent's own name reaches the agent's handlers. *registry.Registry
// satisfies it; it is defined here because this package is its only
// consumer, and a test substitutes a map.
type agentLookup interface {
	// Lookup returns the agent with the name, or an error matching
	// registry.ErrNotFound when there is none or the name is not a name.
	Lookup(ctx context.Context, fqdn string) (*registry.Agent, *registry.Challenge, error)
}

// hostRouter is the outermost handler: it decides from the request's Host
// whether the request is for the entity's name, which serves the entity
// key, for a registered agent's own name, in which case the agent's
// handlers answer, or for this server's API, which everything else is. An
// operator may front the server with any name, so a host that is none of
// those is still the API; only a name the registry knows and hosts is
// treated as an agent host. A self-managed agent hosts its own documents
// on its name, so the router never claims it: a request for that name is
// the API like any other.
type hostRouter struct {
	// baseHost is the host of Deps.BaseURL as hostName returns it. A
	// request for it is the API without a lookup. Empty means every
	// request is looked up.
	baseHost string
	// entityHost is the entity's name as hostName returns it, checked
	// after the base host and before the registry, so no store read is
	// spent on it. Empty means no entity host.
	entityHost string
	agents     agentLookup
	// agent serves requests for an agent's own name; the agent is in the
	// request's context for agentFrom.
	agent http.Handler
	// entity serves requests for the entity's name.
	entity http.Handler
	// api serves everything else.
	api http.Handler
}

// ServeHTTP implements http.Handler.
func (h *hostRouter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	name := hostName(r.Host)
	if name == "" || name == h.baseHost {
		h.api.ServeHTTP(w, r)
		return
	}
	if name == h.entityHost && h.entity != nil {
		h.entity.ServeHTTP(w, r)
		return
	}
	agent, _, err := h.agents.Lookup(r.Context(), name)
	switch {
	case err == nil && agent.SelfManaged:
		h.api.ServeHTTP(w, r)
	case err == nil:
		h.agent.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), agentKey{}, agent)))
	case errors.Is(err, registry.ErrNotFound):
		h.api.ServeHTTP(w, r)
	default:
		http.Error(w, "looking up the request's host failed", http.StatusInternalServerError)
	}
}

// hostName is the name a request's Host header, or a URL's host, names:
// the port stripped, lower case, no trailing dot. An IPv6 literal keeps its
// brackets, which no agent name has, so it never matches one.
func hostName(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

// baseHostName is the host of the configured base URL as hostName returns
// it, or empty when there is no base URL or it has no host.
func baseHostName(baseURL string) string {
	u, err := url.Parse(baseURL)
	if err != nil {
		return ""
	}
	return hostName(u.Host)
}

// agentKey is the context key the host router stores the agent under.
type agentKey struct{}

// agentFrom returns the agent the host router found for the request's
// Host. It is only ever absent on a handler that is not on the agent mux.
func agentFrom(ctx context.Context) (*registry.Agent, bool) {
	a, ok := ctx.Value(agentKey{}).(*registry.Agent)
	return a, ok && a != nil
}
