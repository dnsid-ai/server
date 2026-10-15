package scenarios_test

import (
	"net"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/dnsid-ai/server/conformance"
)

// fakeNameserver answers _dnsid TXT queries from the fake registry's
// agents, over UDP and TCP on a free port, so a spec scenario can resolve
// a record. It does what dnsid-server's local nameserver does from the
// memory provider. A name with no agent is NXDOMAIN; a dropped agent
// (f.unpublished) has no record either.
func fakeNameserver(t *testing.T, f *fakeRegistry) string {
	t.Helper()
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		q := r.Question[0]
		name := strings.TrimSuffix(strings.ToLower(q.Name), ".")
		domain, ok := strings.CutPrefix(name, "_dnsid.")
		f.mu.Lock()
		a := f.agents[domain]
		values := f.records(a)
		f.mu.Unlock()
		switch {
		case !ok || a == nil:
			m.Rcode = dns.RcodeNameError
		case q.Qtype == dns.TypeTXT:
			for _, v := range values {
				var parts []string
				for len(v) > 255 {
					parts, v = append(parts, v[:255]), v[255:]
				}
				m.Answer = append(m.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60}, Txt: append(parts, v)})
			}
		}
		_ = w.WriteMsg(m)
	})
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	udp := &dns.Server{PacketConn: pc, Handler: handler}
	tcp := &dns.Server{Listener: ln, Handler: handler}
	started := make(chan struct{}, 2)
	udp.NotifyStartedFunc = func() { started <- struct{}{} }
	tcp.NotifyStartedFunc = func() { started <- struct{}{} }
	go func() { _ = udp.ActivateAndServe() }()
	go func() { _ = tcp.ActivateAndServe() }()
	<-started
	<-started
	t.Cleanup(func() {
		_ = udp.Shutdown()
		_ = tcp.Shutdown()
	})
	return pc.LocalAddr().String()
}

// specTarget is a target for the spec suite: the fake registry, its
// nameserver as the resolver, and the agent handed over.
func specTarget(t *testing.T, f *fakeRegistry, agent string) conformance.Target {
	t.Helper()
	target := newFakeRegistry(t, f)
	target.Resolver = fakeNameserver(t, f)
	target.AgentFQDN = agent
	return target
}
