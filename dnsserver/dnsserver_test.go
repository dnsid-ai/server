package dnsserver_test

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/dnsserver"
	"github.com/dnsid-ai/server/registry"
)

const zone, agent = "agents.example.test", "alice.agents.example.test"

func start(t *testing.T) (*dnsserver.Server, *registry.MemoryDNSProvider) {
	t.Helper()
	provider := registry.NewMemoryDNSProvider(zone, "other.example.test")
	srv, err := dnsserver.Listen("127.0.0.1:0", provider)
	require.NoError(t, err)
	t.Cleanup(func() { _ = srv.Close() })
	return srv, provider
}

func publish(t *testing.T, provider *registry.MemoryDNSProvider, records ...registry.Record) {
	t.Helper()
	require.NoError(t, provider.Publish(context.Background(), zone, agent, records))
}

// query sends one question over net and returns the answer.
func query(t *testing.T, addr, network, name string, qtype uint16) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	c := &dns.Client{Net: network, Timeout: 5 * time.Second}
	in, _, err := c.Exchange(m, addr)
	require.NoErrorf(t, err, "%s query for %s over %s", dns.TypeToString[qtype], name, network)
	return in
}

// txtValue joins the character-strings of every TXT answer, as a resolver
// does.
func txtValues(in *dns.Msg) []string {
	var out []string
	for _, rr := range in.Answer {
		if txt, ok := rr.(*dns.TXT); ok {
			out = append(out, strings.Join(txt.Txt, ""))
		}
	}
	return out
}

func TestServesTXTOverUDPAndTCP(t *testing.T) {
	srv, provider := start(t)
	publish(t, provider, registry.Record{Name: "_dnsid." + agent, Type: "TXT", TTL: 30 * time.Second, Value: "v=dnsid-draft-01;gi=example.test"})

	for _, network := range []string{"udp", "tcp"} {
		in := query(t, srv.Addr(), network, "_DNSID."+agent, dns.TypeTXT)
		assert.Equal(t, dns.RcodeSuccess, in.Rcode, network)
		assert.True(t, in.Authoritative, "%s: the answer is authoritative", network)
		assert.Equal(t, []string{"v=dnsid-draft-01;gi=example.test"}, txtValues(in), network)
		require.Len(t, in.Answer, 1)
		assert.Equal(t, uint32(30), in.Answer[0].Header().Ttl, "the record's TTL")
		assert.Equal(t, "_DNSID."+agent+".", in.Answer[0].Header().Name, "the owner name is echoed as asked")
	}
}

func TestSplitsLongTXTValues(t *testing.T) {
	srv, provider := start(t)
	long := strings.Repeat("0123456789", 60)
	publish(t, provider, registry.Record{Name: "_dnsid." + agent, Type: "TXT", Value: long})

	in := query(t, srv.Addr(), "tcp", "_dnsid."+agent, dns.TypeTXT)
	require.Len(t, in.Answer, 1)
	txt, ok := in.Answer[0].(*dns.TXT)
	require.True(t, ok)
	assert.Len(t, txt.Txt, 3, "600 bytes is three character-strings")
	for _, s := range txt.Txt {
		assert.LessOrEqual(t, len(s), 255)
	}
	assert.Equal(t, []string{long}, txtValues(in), "the value comes back whole")
	assert.Equal(t, uint32(dnsserver.DefaultTTL/time.Second), in.Answer[0].Header().Ttl, "a record with no TTL gets the default")

	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn("_dnsid."+agent), dns.TypeTXT)
	m.SetEdns0(4096, false)
	c := &dns.Client{Net: "udp", Timeout: 5 * time.Second}
	in, _, err := c.Exchange(m, srv.Addr())
	require.NoError(t, err)
	assert.False(t, in.Truncated, "600 bytes fits a UDP answer with EDNS")
	assert.Equal(t, []string{long}, txtValues(in))
}

// TestAnswersAnyRecordType: the nameserver serves whatever the provider
// holds; an address record needs nothing from it.
func TestAnswersAnyRecordType(t *testing.T) {
	srv, provider := start(t)
	publish(t, provider,
		registry.Record{Name: "_dnsid." + agent, Type: "TXT", Value: "v=1"},
		registry.Record{Name: agent, Type: "A", Value: "192.0.2.1"},
		registry.Record{Name: "www." + agent, Type: "CNAME", Value: "ingress.example.test"},
	)

	in := query(t, srv.Addr(), "udp", agent, dns.TypeA)
	require.Len(t, in.Answer, 1)
	a, ok := in.Answer[0].(*dns.A)
	require.True(t, ok)
	assert.Equal(t, net.IPv4(192, 0, 2, 1).To4(), a.A)

	in = query(t, srv.Addr(), "udp", "www."+agent, dns.TypeCNAME)
	require.Len(t, in.Answer, 1)
	cname, ok := in.Answer[0].(*dns.CNAME)
	require.True(t, ok)
	assert.Equal(t, "ingress.example.test.", cname.Target)

	in = query(t, srv.Addr(), "udp", "www."+agent, dns.TypeA)
	require.Len(t, in.Answer, 1, "an A query at a CNAME answers the CNAME")
	assert.Equal(t, dns.TypeCNAME, in.Answer[0].Header().Rrtype)

	in = query(t, srv.Addr(), "udp", agent, dns.TypeTXT)
	assert.Equal(t, dns.RcodeSuccess, in.Rcode, "a name with other records answers no data, not NXDOMAIN")
	assert.Empty(t, in.Answer)
}

func TestNegativeAnswers(t *testing.T) {
	srv, provider := start(t)
	publish(t, provider, registry.Record{Name: "_dnsid." + agent, Type: "TXT", Value: "v=1"})

	in := query(t, srv.Addr(), "udp", "nobody."+zone, dns.TypeTXT)
	assert.Equal(t, dns.RcodeNameError, in.Rcode, "NXDOMAIN under a held zone")
	assert.True(t, in.Authoritative)
	in = query(t, srv.Addr(), "tcp", "nobody.other.example.test", dns.TypeA)
	assert.Equal(t, dns.RcodeNameError, in.Rcode, "NXDOMAIN under the second zone")

	in = query(t, srv.Addr(), "udp", agent, dns.TypeTXT)
	assert.Equal(t, dns.RcodeSuccess, in.Rcode, "a name with records below it exists")
	assert.Empty(t, in.Answer)
	in = query(t, srv.Addr(), "udp", zone, dns.TypeSOA)
	assert.Equal(t, dns.RcodeSuccess, in.Rcode, "the apex exists")

	for _, name := range []string{"example.test", "agent.example.com", "agents.example.test.evil.test", "."} {
		in = query(t, srv.Addr(), "udp", name, dns.TypeTXT)
		assert.Equalf(t, dns.RcodeRefused, in.Rcode, "REFUSED outside every held zone: %s", name)
		assert.False(t, in.Authoritative)
	}
}

func TestReflectsTheProvider(t *testing.T) {
	srv, provider := start(t)
	publish(t, provider, registry.Record{Name: "_dnsid." + agent, Type: "TXT", Value: "v=1"})
	in := query(t, srv.Addr(), "udp", "_dnsid."+agent, dns.TypeTXT)
	assert.Equal(t, []string{"v=1"}, txtValues(in))

	require.NoError(t, provider.Update(context.Background(), zone, agent, []registry.Record{{Name: "_dnsid." + agent, Type: "TXT", Value: "v=2"}}))
	in = query(t, srv.Addr(), "udp", "_dnsid."+agent, dns.TypeTXT)
	assert.Equal(t, []string{"v=2"}, txtValues(in), "an update shows on the next query")

	require.NoError(t, provider.Remove(context.Background(), zone, agent))
	in = query(t, srv.Addr(), "udp", "_dnsid."+agent, dns.TypeTXT)
	assert.Equal(t, dns.RcodeNameError, in.Rcode, "a removed record is gone on the next query")
}

func TestCloseStopsBothListeners(t *testing.T) {
	provider := registry.NewMemoryDNSProvider(zone)
	srv, err := dnsserver.Listen("127.0.0.1:0", provider)
	require.NoError(t, err)
	addr := srv.Addr()
	_, port, err := net.SplitHostPort(addr)
	require.NoError(t, err)
	assert.NotEqual(t, "0", port, "port 0 picked a free port")
	require.NoError(t, srv.Close())
	assert.NoError(t, srv.Close(), "a second close is harmless")

	ln, err := net.Listen("tcp", addr)
	if assert.NoError(t, err, "the TCP port is free again") {
		ln.Close()
	}
	pc, err := net.ListenPacket("udp", addr)
	if assert.NoError(t, err, "the UDP port is free again") {
		pc.Close()
	}
}

func TestListenRefusesABadAddress(t *testing.T) {
	_, err := dnsserver.Listen("not an address", registry.NewMemoryDNSProvider(zone))
	require.Error(t, err)
	_, err = dnsserver.Listen("127.0.0.1:0", nil)
	require.Error(t, err, "a provider is required")
}
