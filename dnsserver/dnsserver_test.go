package dnsserver_test

import (
	"context"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/dnsid-ai/server/dnsserver"
	"github.com/dnsid-ai/server/registry"
)

const (
	agent   = "agent.example.test"
	unknown = "nobody.example.test"
)

// A record longer than one TXT string can carry, so the server has to
// split it, and longer than a 512-byte UDP reply, so the server has to
// truncate it unless the client allows more.
var longRecord = "v=dnsid1;sg=" + strings.Repeat("abcdefghij", 60)

func newServer(t *testing.T) (*dnsserver.Server, *registry.MemoryDNSProvider) {
	t.Helper()
	provider := &registry.MemoryDNSProvider{}
	srv, err := dnsserver.Listen(t.Context(), dnsserver.Config{
		Addr:    "127.0.0.1:0",
		Records: provider,
		Logger:  slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(func() {
		if err := srv.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return srv, provider
}

// query sends one question to addr over the given network and returns the
// reply. edns is the UDP buffer size the client advertises, 0 for none.
func query(t *testing.T, network, addr, name string, qtype uint16, edns uint16) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	if edns > 0 {
		m.SetEdns0(edns, false)
	}
	c := &dns.Client{Net: network, Timeout: 2 * time.Second}
	r, _, err := c.ExchangeContext(t.Context(), m, addr)
	if err != nil {
		t.Fatalf("query %s %s over %s: %v", name, dns.TypeToString[qtype], network, err)
	}
	return r
}

func txtValue(t *testing.T, r *dns.Msg) string {
	t.Helper()
	if len(r.Answer) != 1 {
		t.Fatalf("answer has %d records, want 1: %v", len(r.Answer), r.Answer)
	}
	txt, ok := r.Answer[0].(*dns.TXT)
	if !ok {
		t.Fatalf("answer is %T, want *dns.TXT", r.Answer[0])
	}
	for i, s := range txt.Txt {
		if len(s) > 255 {
			t.Errorf("TXT string %d is %d bytes, want at most 255", i, len(s))
		}
	}
	return strings.Join(txt.Txt, "")
}

func TestAnswersTXT(t *testing.T) {
	srv, provider := newServer(t)
	ctx := t.Context()
	if err := provider.PublishRecord(ctx, agent, "v=dnsid1;gi=example.test"); err != nil {
		t.Fatal(err)
	}

	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) {
			r := query(t, network, srv.Addr(), "_dnsid."+agent, dns.TypeTXT, 0)
			if r.Rcode != dns.RcodeSuccess {
				t.Fatalf("rcode = %s, want NOERROR", dns.RcodeToString[r.Rcode])
			}
			if !r.Authoritative {
				t.Error("reply is not authoritative")
			}
			if r.RecursionAvailable {
				t.Error("reply offers recursion")
			}
			if got := txtValue(t, r); got != "v=dnsid1;gi=example.test" {
				t.Fatalf("TXT = %q, want v=dnsid1;gi=example.test", got)
			}
			if ttl := r.Answer[0].Header().Ttl; ttl == 0 {
				t.Error("TTL is 0")
			}
		})
	}

	t.Run("case and trailing dot do not matter", func(t *testing.T) {
		r := query(t, "udp", srv.Addr(), "_DNSID.Agent.Example.TEST.", dns.TypeTXT, 0)
		if r.Rcode != dns.RcodeSuccess {
			t.Fatalf("rcode = %s, want NOERROR", dns.RcodeToString[r.Rcode])
		}
		if got := txtValue(t, r); got != "v=dnsid1;gi=example.test" {
			t.Fatalf("TXT = %q", got)
		}
	})
}

func TestLongRecord(t *testing.T) {
	srv, provider := newServer(t)
	if err := provider.PublishRecord(t.Context(), agent, longRecord); err != nil {
		t.Fatal(err)
	}

	t.Run("tcp carries it whole", func(t *testing.T) {
		r := query(t, "tcp", srv.Addr(), "_dnsid."+agent, dns.TypeTXT, 0)
		if r.Truncated {
			t.Fatal("tcp reply is truncated")
		}
		if got := txtValue(t, r); got != longRecord {
			t.Fatalf("TXT = %q, want the long record", got)
		}
	})
	t.Run("udp with edns carries it whole", func(t *testing.T) {
		r := query(t, "udp", srv.Addr(), "_dnsid."+agent, dns.TypeTXT, 4096)
		if r.Truncated {
			t.Fatal("udp reply with EDNS0 is truncated")
		}
		if got := txtValue(t, r); got != longRecord {
			t.Fatalf("TXT = %q, want the long record", got)
		}
	})
	t.Run("udp without edns is truncated", func(t *testing.T) {
		r := query(t, "udp", srv.Addr(), "_dnsid."+agent, dns.TypeTXT, 0)
		if !r.Truncated {
			t.Fatal("udp reply without EDNS0 is not truncated")
		}
		if r.Rcode != dns.RcodeSuccess {
			t.Fatalf("rcode = %s, want NOERROR", dns.RcodeToString[r.Rcode])
		}
	})
}

// TestResolver is the done-when line of step 4.3: a resolver pointed at
// the listener returns the TXT record. Go's resolver is what dnsid-go
// reads records with, and it retries over TCP when a UDP reply is
// truncated, so the long record is the interesting one.
func TestResolver(t *testing.T) {
	srv, provider := newServer(t)
	if err := provider.PublishRecord(t.Context(), agent, longRecord); err != nil {
		t.Fatal(err)
	}
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, srv.Addr())
		},
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	values, err := resolver.LookupTXT(ctx, "_dnsid."+agent)
	if err != nil {
		t.Fatalf("LookupTXT: %v", err)
	}
	if len(values) != 1 || values[0] != longRecord {
		t.Fatalf("LookupTXT = %q, want the long record", values)
	}
	if _, err := resolver.LookupTXT(ctx, "_dnsid."+unknown); err == nil {
		t.Fatal("LookupTXT(unknown) returned no error")
	}
}

func TestNegativeAnswers(t *testing.T) {
	srv, provider := newServer(t)
	if err := provider.PublishRecord(t.Context(), agent, "v=dnsid1"); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name  string
		qname string
		qtype uint16
		rcode int
	}{
		{"other type at the record name is NODATA", "_dnsid." + agent, dns.TypeA, dns.RcodeSuccess},
		{"the agent name itself is NODATA", agent, dns.TypeTXT, dns.RcodeSuccess},
		{"the agent name itself for A is NODATA", agent, dns.TypeA, dns.RcodeSuccess},
		{"record name of an unknown agent is NXDOMAIN", "_dnsid." + unknown, dns.TypeTXT, dns.RcodeNameError},
		{"unknown name is NXDOMAIN", unknown, dns.TypeA, dns.RcodeNameError},
		{"a name below the record is NXDOMAIN", "x._dnsid." + agent, dns.TypeTXT, dns.RcodeNameError},
		{"the zone apex is NXDOMAIN", "example.test", dns.TypeSOA, dns.RcodeNameError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := query(t, "udp", srv.Addr(), tt.qname, tt.qtype, 0)
			if r.Rcode != tt.rcode {
				t.Fatalf("rcode = %s, want %s", dns.RcodeToString[r.Rcode], dns.RcodeToString[tt.rcode])
			}
			if len(r.Answer) != 0 {
				t.Fatalf("answer = %v, want none", r.Answer)
			}
			if !r.Authoritative {
				t.Error("reply is not authoritative")
			}
		})
	}

	t.Run("other class is REFUSED", func(t *testing.T) {
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn("_dnsid."+agent), dns.TypeTXT)
		m.Question[0].Qclass = dns.ClassCHAOS
		c := &dns.Client{Net: "udp", Timeout: 2 * time.Second}
		r, _, err := c.ExchangeContext(t.Context(), m, srv.Addr())
		if err != nil {
			t.Fatal(err)
		}
		if r.Rcode != dns.RcodeRefused {
			t.Fatalf("rcode = %s, want REFUSED", dns.RcodeToString[r.Rcode])
		}
	})
}

// TestFollowsProvider checks that the nameserver reads the provider live,
// which is what lets step 4.4 republish on every transition.
func TestFollowsProvider(t *testing.T) {
	srv, provider := newServer(t)
	ctx := t.Context()
	name := "_dnsid." + agent

	if r := query(t, "udp", srv.Addr(), name, dns.TypeTXT, 0); r.Rcode != dns.RcodeNameError {
		t.Fatalf("before publish: rcode = %s, want NXDOMAIN", dns.RcodeToString[r.Rcode])
	}
	if err := provider.PublishRecord(ctx, agent, "v=dnsid1;one"); err != nil {
		t.Fatal(err)
	}
	if got := txtValue(t, query(t, "udp", srv.Addr(), name, dns.TypeTXT, 0)); got != "v=dnsid1;one" {
		t.Fatalf("after publish: TXT = %q", got)
	}
	if err := provider.UpdateRecord(ctx, agent, "v=dnsid1;two"); err != nil {
		t.Fatal(err)
	}
	if got := txtValue(t, query(t, "udp", srv.Addr(), name, dns.TypeTXT, 0)); got != "v=dnsid1;two" {
		t.Fatalf("after update: TXT = %q", got)
	}
	if err := provider.RemoveRecord(ctx, agent); err != nil {
		t.Fatal(err)
	}
	if r := query(t, "udp", srv.Addr(), name, dns.TypeTXT, 0); r.Rcode != dns.RcodeNameError {
		t.Fatalf("after remove: rcode = %s, want NXDOMAIN", dns.RcodeToString[r.Rcode])
	}
}

func TestListenErrors(t *testing.T) {
	provider := &registry.MemoryDNSProvider{}
	tests := []struct {
		name string
		cfg  dnsserver.Config
	}{
		{"no records", dnsserver.Config{Addr: "127.0.0.1:0"}},
		{"no address", dnsserver.Config{Records: provider}},
		{"bad address", dnsserver.Config{Addr: "127.0.0.1:notaport", Records: provider}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, err := dnsserver.Listen(t.Context(), tt.cfg)
			if err == nil {
				srv.Close()
				t.Fatal("Listen returned no error")
			}
		})
	}
}

func TestCloseStopsServing(t *testing.T) {
	provider := &registry.MemoryDNSProvider{}
	srv, err := dnsserver.Listen(t.Context(), dnsserver.Config{Addr: "127.0.0.1:0", Records: provider})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	addr := srv.Addr()
	if err := srv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	c := &dns.Client{Net: "tcp", Timeout: time.Second}
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn("_dnsid."+agent), dns.TypeTXT)
	if _, _, err := c.ExchangeContext(t.Context(), m, addr); err == nil {
		t.Fatal("a query after Close succeeded")
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}
