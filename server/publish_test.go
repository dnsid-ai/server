package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"

	dnsid "github.com/dnsid-ai/dnsid-go"

	"github.com/dnsid-ai/server/dnsserver"
	"github.com/dnsid-ai/server/registry"
)

// lookupTXT resolves name through the nameserver at addr with Go's
// resolver, the way dnsid-go reads a record, and joins the strings.
func lookupTXT(t *testing.T, addr, name string) ([]string, error) {
	t.Helper()
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}}
	return resolver.LookupTXT(t.Context(), name+".")
}

// TestRecordPublishedToNameserver is the local profile end to end: the
// server publishes into the memory provider the nameserver answers from,
// so a resolver pointed at it sees the signed record after registration,
// still after the challenge, and nothing after revocation.
func TestRecordPublishedToNameserver(t *testing.T) {
	provider := &registry.MemoryDNSProvider{}
	ns, err := dnsserver.Listen(t.Context(), dnsserver.Config{Addr: "127.0.0.1:0", Records: provider, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ns.Close() })
	priv, key := testAgentKey(t)
	h, _ := newTestServer(t, Deps{BaseURL: "http://localhost:8080", DNSProvider: provider})
	created := register(t, h, "alice", key)
	name := "_dnsid." + created.Domain

	check := func(t *testing.T, state string) {
		t.Helper()
		values, err := lookupTXT(t, ns.Addr(), name)
		if err != nil || len(values) != 1 {
			t.Fatalf("TXT %s = %v, %v; want one record", name, values, err)
		}
		rec, err := dnsid.ParseTXTRecord(values[0])
		if err != nil {
			t.Fatalf("the published record %q does not parse: %v", values[0], err)
		}
		if rec.KeyURI != created.PublicationConfig.KuURL || rec.StatusURI != created.PublicationConfig.StatusURL || rec.LogRef != created.PublicationConfig.LogRef {
			t.Fatalf("published record %+v does not match publication_config %+v", rec, created.PublicationConfig)
		}
		detail := statusOf(t, h, created.Domain)
		if !detail.DNSPublished || string(detail.ProtocolStatus.State) != state {
			t.Fatalf("status reports dns_published %v in %s, want published in %s", detail.DNSPublished, detail.ProtocolStatus.State, state)
		}
	}
	check(t, "PROVISIONING")

	detail := statusOf(t, h, created.Domain)
	rec := do(t, h, http.MethodPost, "/api/v1/agent/"+created.Domain+"/challenge", ChallengeRequest{Nonce: detail.Challenge, Signature: base64.RawURLEncoding.EncodeToString(signNonce(priv, detail.Challenge))})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("challenge = %d: %s", rec.Code, rec.Body.String())
	}
	check(t, "ACTIVE")

	rec = do(t, h, http.MethodPost, "/api/v1/agent/"+created.Domain+"/revoke", RevokeAgentRequest{Reason: KeyCompromise})
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke = %d: %s", rec.Code, rec.Body.String())
	}
	if values, err := lookupTXT(t, ns.Addr(), name); err == nil || len(values) != 0 {
		t.Fatalf("after revocation TXT %s = %v, %v; want no record", name, values, err)
	}
	if detail := statusOf(t, h, created.Domain); detail.DNSPublished {
		t.Fatal("status reports a revoked agent as published")
	}
}

// statusOf reads the agent's detail.
func statusOf(t *testing.T, h http.Handler, fqdn string) AgentDetail {
	t.Helper()
	rec := do(t, h, http.MethodGet, "/api/v1/agent/"+fqdn+"/status", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	var detail AgentDetail
	if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	return detail
}

// TestObserverAfterPublish checks that an Observer the deps name is told
// after the record is in the provider, and that a provider the server
// built itself is used when none is given.
func TestObserverAfterPublish(t *testing.T) {
	provider := &registry.MemoryDNSProvider{}
	var seen []string
	obs := observerFunc(func(_ context.Context, agent *registry.Agent, event *registry.Event) {
		_, published := provider.Record(agent.FQDN)
		seen = append(seen, string(event.Type)+":"+strings.ToLower(map[bool]string{true: "published", false: "absent"}[published]))
	})
	_, key := testAgentKey(t)
	h, _ := newTestServer(t, Deps{DNSProvider: provider, Observer: obs})
	created := register(t, h, "alice", key)
	if rec := do(t, h, http.MethodPost, "/api/v1/agent/"+created.Domain+"/cancel", nil); rec.Code != http.StatusOK {
		t.Fatalf("cancel = %d: %s", rec.Code, rec.Body.String())
	}
	if want := []string{"REGISTRATION:published", "REVOCATION:absent"}; strings.Join(seen, ",") != strings.Join(want, ",") {
		t.Fatalf("observer saw %v, want %v", seen, want)
	}

	h, _ = newTestServer(t, Deps{})
	created = register(t, h, "bob", key)
	if !statusOf(t, h, created.Domain).DNSPublished {
		t.Fatal("with no provider given the agent is not reported published")
	}
}

type observerFunc func(context.Context, *registry.Agent, *registry.Event)

func (f observerFunc) Observe(ctx context.Context, a *registry.Agent, e *registry.Event) {
	f(ctx, a, e)
}
