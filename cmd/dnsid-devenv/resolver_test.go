package main

import (
	"context"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"
)

// recordsStub is a nameserver standing in for dnsid-server's: it answers
// one TXT at one name and NXDOMAIN elsewhere, and remembers what it was
// asked.
type recordsStub struct {
	name, txt string
	mu        sync.Mutex
	asked     []string
}

func (s *recordsStub) questions() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.asked)
}

func (s *recordsStub) ServeDNS(w dns.ResponseWriter, req *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(req)
	m.Authoritative = true
	q := req.Question[0]
	s.mu.Lock()
	s.asked = append(s.asked, q.Name)
	s.mu.Unlock()
	if strings.EqualFold(strings.TrimSuffix(q.Name, "."), s.name) && q.Qtype == dns.TypeTXT {
		m.Answer = []dns.RR{&dns.TXT{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60}, Txt: []string{s.txt}}}
	} else {
		m.Rcode = dns.RcodeNameError
	}
	_ = w.WriteMsg(m)
}

// TestResolver checks what the resolver answers for the environment's
// names, that _dnsid queries under the zone reach the server's
// nameserver, and that anything else is refused when there is no
// upstream. It asks over UDP and TCP and through Go's resolver, which is
// how dnsid-go and the runner read it.
func TestResolver(t *testing.T) {
	records := &recordsStub{name: "_dnsid.alice.agents.example.test", txt: "v=dnsid1"}
	recordsNS, err := listenDNS(t.Context(), "127.0.0.1:0", records)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = recordsNS.Close() })
	c := config{Zone: "agents.example.test", Entity: "example.test", BaseHost: "localhost", HTTPSListen: "127.0.0.1:8443", ServerDNSListen: recordsNS.Addr()}
	r := newResolver(c)
	r.upstream = nil
	ns, err := listenDNS(t.Context(), "127.0.0.1:0", r)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ns.Close() })

	ask := func(t *testing.T, network, name string, qtype uint16) *dns.Msg {
		t.Helper()
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(name), qtype)
		m.SetEdns0(1232, false)
		resp, _, err := (&dns.Client{Net: network}).Exchange(m, ns.Addr())
		if err != nil {
			t.Fatalf("%s %s over %s: %v", dns.TypeToString[qtype], name, network, err)
		}
		return resp
	}
	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) {
			for _, name := range []string{"localhost", "agents.example.test", "example.test", "alice.agents.example.test", "Deep.Sub.AGENTS.example.test"} {
				resp := ask(t, network, name, dns.TypeA)
				if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 || !resp.Authoritative {
					t.Fatalf("A %s: rcode %s, %d answers, authoritative %v", name, dns.RcodeToString[resp.Rcode], len(resp.Answer), resp.Authoritative)
				}
				if a, ok := resp.Answer[0].(*dns.A); !ok || !a.A.Equal(net.IPv4(127, 0, 0, 1)) {
					t.Fatalf("A %s = %v, want 127.0.0.1", name, resp.Answer[0])
				}
			}
			if resp := ask(t, network, "alice.agents.example.test", dns.TypeAAAA); resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 0 {
				t.Fatalf("AAAA on an agent name: rcode %s, %d answers; want an empty NOERROR", dns.RcodeToString[resp.Rcode], len(resp.Answer))
			}
			resp := ask(t, network, "_dnsid.alice.agents.example.test", dns.TypeTXT)
			if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
				t.Fatalf("TXT _dnsid.alice: rcode %s, %d answers; want the forwarded record", dns.RcodeToString[resp.Rcode], len(resp.Answer))
			}
			if txt, ok := resp.Answer[0].(*dns.TXT); !ok || strings.Join(txt.Txt, "") != "v=dnsid1" {
				t.Fatalf("TXT _dnsid.alice = %v, want the stub's record", resp.Answer[0])
			}
			if resp := ask(t, network, "_dnsid.bob.agents.example.test", dns.TypeTXT); resp.Rcode != dns.RcodeNameError {
				t.Fatalf("TXT _dnsid.bob: rcode %s, want NXDOMAIN forwarded from the records server", dns.RcodeToString[resp.Rcode])
			}
			if resp := ask(t, network, "example.com", dns.TypeA); resp.Rcode != dns.RcodeRefused {
				t.Fatalf("A example.com with no upstream: rcode %s, want REFUSED", dns.RcodeToString[resp.Rcode])
			}
			if resp := ask(t, network, "_dnsid.example.com", dns.TypeTXT); resp.Rcode != dns.RcodeRefused {
				t.Fatalf("TXT _dnsid.example.com with no upstream: rcode %s, want REFUSED, not a query to the records server", dns.RcodeToString[resp.Rcode])
			}
		})
	}
	for _, asked := range records.questions() {
		if !strings.HasSuffix(asked, ".agents.example.test.") {
			t.Fatalf("the records server was asked %q, which is not under the zone", asked)
		}
	}

	t.Run("through Go's resolver", func(t *testing.T) {
		resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, ns.Addr())
		}}
		ips, err := resolver.LookupIPAddr(t.Context(), "alice.agents.example.test.")
		if err != nil || len(ips) != 1 || !ips[0].IP.Equal(net.IPv4(127, 0, 0, 1)) {
			t.Fatalf("LookupIPAddr = %v, %v; want 127.0.0.1", ips, err)
		}
		values, err := resolver.LookupTXT(t.Context(), "_dnsid.alice.agents.example.test.")
		if err != nil || len(values) != 1 || values[0] != "v=dnsid1" {
			t.Fatalf("LookupTXT = %v, %v; want the record", values, err)
		}
	})
}
