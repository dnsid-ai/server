package conformance

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// stubNameserver answers TXT queries for the names in records, each as
// 255-byte character-strings, over UDP and TCP on a free port, and
// NXDOMAIN for everything else.
func stubNameserver(t *testing.T, records map[string][]string) string {
	t.Helper()
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		q := r.Question[0]
		values, ok := records[strings.ToLower(q.Name)]
		if !ok {
			m.Rcode = dns.RcodeNameError
		} else if q.Qtype == dns.TypeTXT {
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

// TestAgentRecord reads the record through a stub nameserver. The
// strings of a long record are joined and exactly one record is
// required. A missing name is an ordinary failure, a dead resolver is
// the unreachable precondition, and no agent name is its own
// precondition.
func TestAgentRecord(t *testing.T) {
	long := "v=dnsid-draft-01;sg=" + strings.Repeat("abcdefghij", 40) + ";su=https://registry.test/status/alice.test"
	addr := stubNameserver(t, map[string][]string{
		"_dnsid.alice.test.": {long},
		"_dnsid.twins.test.": {"v=dnsid-draft-01;a=1", "v=dnsid-draft-01;a=2"},
	})

	t.Run("long record joined and kept", func(t *testing.T) {
		target := &Target{AgentFQDN: "Alice.Test.", Resolver: addr}
		got, err := target.AgentRecord(t.Context())
		if err != nil || got != long {
			t.Fatalf("AgentRecord = %q, %v; want the record", got, err)
		}
		target.Resolver = "127.0.0.1:1" // nothing listens; the kept record is answered
		if got, err := target.AgentRecord(t.Context()); err != nil || got != long {
			t.Fatalf("second AgentRecord = %q, %v; want the kept record", got, err)
		}
	})

	t.Run("two records", func(t *testing.T) {
		target := &Target{AgentFQDN: "twins.test", Resolver: addr}
		var pe *PreconditionError
		if _, err := target.AgentRecord(t.Context()); err == nil || errors.As(err, &pe) {
			t.Fatalf("AgentRecord = %v, want a failure", err)
		}
	})

	t.Run("no record", func(t *testing.T) {
		target := &Target{AgentFQDN: "nobody.test", Resolver: addr}
		var pe *PreconditionError
		if _, err := target.AgentRecord(t.Context()); err == nil || errors.As(err, &pe) {
			t.Fatalf("AgentRecord = %v, want a failure, not a precondition", err)
		}
	})

	t.Run("no agent name", func(t *testing.T) {
		target := &Target{Resolver: addr}
		var pe *PreconditionError
		if _, err := target.AgentRecord(t.Context()); !errors.As(err, &pe) || pe.Code != CodeMissingAgentFQDN {
			t.Fatalf("AgentRecord = %v, want the %s precondition", err, CodeMissingAgentFQDN)
		}
	})

	t.Run("dead resolver", func(t *testing.T) {
		ln, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		dead := ln.LocalAddr().String()
		ln.Close()
		target := &Target{AgentFQDN: "alice.test", Resolver: dead, HTTPClient: nil}
		ctx, cancel := context.WithTimeout(t.Context(), DefaultTimeout)
		defer cancel()
		var pe *PreconditionError
		if _, err := target.AgentRecord(ctx); !errors.As(err, &pe) || pe.Code != CodeTargetUnreachable {
			t.Fatalf("AgentRecord = %v, want the %s precondition", err, CodeTargetUnreachable)
		}
	})
}
