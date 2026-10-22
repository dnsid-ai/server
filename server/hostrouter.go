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

// hostRouter is the handler in front of everything else the server
// serves. It reads the request's Host and decides where the request
// goes: a managed agent's name goes to the agent handler, with the agent
// in the request's context, and every other host goes to the API as it
// was before host routing, auth middleware and all.
//
// An agent host is a name strictly under the managed zone. A host that
// is empty, an IP literal, not a DNS name, the zone itself or a name
// outside the zone is the API's. A name under the zone that the registry
// does not hold is 404 in the contract's error shape, and a lookup that
// fails is 500: a request for an agent's documents never falls through
// to the API, where the answer would be wrong for the host.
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

// agentName returns the name a request's Host names under the managed
// zone, normalised, and whether it names one. The port is dropped first,
// since a client reaching a host on a port other than the default sends
// it in the header.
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

// agentFrom returns the agent whose host the request came in on, put in
// ctx by the host router. ok is false on the API, where no host names an
// agent.
func agentFrom(ctx context.Context) (agent *registry.Agent, ok bool) {
	agent, ok = ctx.Value(agentKey{}).(*registry.Agent)
	return agent, ok
}

// newAgentMux returns the mux for requests on an agent's host, where the
// agent's own documents are served: the operational key document lands
// on it in step 3.2, the status document and the record's other hosts
// in slice 4. It has no routes yet, so every path answers 404 in the
// contract's error shape rather than the mux's text 404, worded so that
// a reader can tell it from the unknown-host answer. Agent hosts are
// public: a relying party fetches from them with no credential, so
// nothing here asks for a principal.
func newAgentMux() *http.ServeMux {
	mux := http.NewServeMux()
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
