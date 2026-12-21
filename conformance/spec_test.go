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

package conformance_test

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/conformance"
)

// stubNameserver answers the lookups the spec suite makes: the TXT values
// at the stub agent's record name, an A record for every name in hosts
// pointing at the loopback address, and NXDOMAIN for any other name. It
// serves UDP alone, which Go's resolver uses unless an answer comes back
// truncated, and these are small.
type stubNameserver struct {
	txt   []string // the TXT values at _dnsid.<stubFQDN>; nil means no such name
	hosts []string // the names with an A record
	after int      // queries answered NXDOMAIN before the record appears
	mu    sync.Mutex
	seen  []string // every question, as "TXT _dnsid.a1b2.agents.test."
}

// recordName is the owner name of the stub agent's record, absolute.
const recordName = "_dnsid." + stubFQDN + "."

func (n *stubNameserver) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = true
	for _, q := range r.Question {
		name := strings.ToLower(q.Name)
		n.mu.Lock()
		n.seen = append(n.seen, dns.TypeToString[q.Qtype]+" "+name)
		asked := len(n.seen)
		n.mu.Unlock()
		header := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: dns.ClassINET, Ttl: 300}
		switch {
		case name == recordName && n.txt != nil && asked > n.after:
			if q.Qtype == dns.TypeTXT {
				for _, value := range n.txt {
					m.Answer = append(m.Answer, &dns.TXT{Hdr: header, Txt: characterStrings(value)})
				}
			}
		case slices.Contains(n.hosts, strings.TrimSuffix(name, ".")):
			if q.Qtype == dns.TypeA {
				m.Answer = append(m.Answer, &dns.A{Hdr: header, A: net.IPv4(127, 0, 0, 1)})
			}
		default:
			m.Rcode = dns.RcodeNameError
		}
	}
	_ = w.WriteMsg(m)
}

// queries returns every question the nameserver was asked.
func (n *stubNameserver) queries() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.seen)
}

// serve starts the nameserver on a free loopback port and returns its
// address as host:port.
func (n *stubNameserver) serve(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	started := make(chan struct{})
	srv := &dns.Server{PacketConn: pc, Handler: n, NotifyStartedFunc: func() { close(started) }}
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

// characterStrings splits a TXT value into the strings of at most 255
// bytes a TXT record carries, which a resolver joins again.
func characterStrings(value string) []string {
	var out []string
	for len(value) > 255 {
		out, value = append(out, value[:255]), value[255:]
	}
	return append(out, value)
}

// specStub is the stub registry as the spec suite meets it: nothing has
// registered, so the operational key it serves is the RFC 8037 key,
// whose private half countersigned the ISSUANCE entry its log holds for
// the agent unless the test gave it a log of its own.
func specStub(t *testing.T, stub *stubRegistrar) *stubRegistrar {
	t.Helper()
	operational := keyProvider(t, "rfc8037-private")
	raw, err := json.Marshal(operational.JWK())
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &stub.got.PublicKey))
	if stub.tlog == nil {
		entry, err := issuanceEntry(t, logRef, stubFQDN, stubEntity, stubCreatedAt, operational.JWK(), keyProvider(t, "ed25519-a-private"), operational)
		require.NoError(t, err)
		stub.tlog = &stubTLog{entries: [][]byte{entry}}
	}
	return stub
}

// specTarget wires the stub registry behind the nameserver and a TLS
// front and resolves the record as the command does before the run. The
// spec suite fetches documents where the record points, so the client
// sends a connection to port 443 of any host to the front, which passes
// it to the stub with its Host header; the front's certificate is
// httptest's, so the client checks nothing.
func specTarget(t *testing.T, stub *stubRegistrar, ns *stubNameserver) conformance.Target {
	t.Helper()
	target := specStub(t, stub).target(t)
	base, err := url.Parse(target.BaseURL)
	require.NoError(t, err)
	front := httptest.NewTLSServer(httputil.NewSingleHostReverseProxy(base))
	t.Cleanup(front.Close)
	dialer := &net.Dialer{}
	target.HTTPClient = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if _, port, _ := net.SplitHostPort(addr); port == "443" {
				addr = front.Listener.Addr().String()
			}
			return dialer.DialContext(ctx, network, addr)
		},
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // see above
	}}
	target.Resolver = ns.serve(t)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	target.Record = target.ResolveRecord(ctx, stubFQDN)
	return target
}

// signedRecord is the stub's record signed by its entity key as the
// nameserver answers it.
func signedRecord(t *testing.T) *stubNameserver {
	t.Helper()
	return &stubNameserver{txt: []string{stubRecord(t).signedTXT(t, fixturePrivate(t, "ed25519-a-private"))}}
}

// TestSpecPasses checks the passing shape of the seven spec scenarios:
// the record was resolved once, before the run, and came back as one
// value from two character-strings; the documents were fetched on the
// hosts the record names; and the API was never asked anything.
func TestSpecPasses(t *testing.T) {
	stub, ns := &stubRegistrar{}, signedRecord(t)
	target := specTarget(t, stub, ns)
	require.NoError(t, target.Record.Err)
	require.Len(t, target.Record.Values, 1)
	assert.Greater(t, len(target.Record.Values[0]), 255, "the record spans two character-strings")

	status, out := runSpec(t, target, "")
	require.Equalf(t, 0, status, "report:\n%s", out)
	assert.Contains(t, out, "7 scenarios (7 passed)")
	assert.Equal(t, []string{"TXT " + recordName}, ns.queries(), "the record is resolved once per run")
	assert.Contains(t, stub.hosts, stubFQDN, "ku fetched on the agent's name")
	assert.Contains(t, stub.hosts, stubEntity, "ek fetched on the entity's name")
	assert.Contains(t, stub.hosts, "registry.test", "su fetched where the record points")
	assert.Empty(t, stub.bodies, "the spec suite registers nothing")

	t.Run("a revoked agent's status document", func(t *testing.T) {
		stub := &stubRegistrar{document: answer{http.StatusOK, `{"state":"REVOKED","lastTransitionAt":"2026-10-14T12:00:00Z","revocationReason":"keyCompromise"}`}}
		status, out := runSpec(t, specTarget(t, stub, signedRecord(t)), "@su-status")
		assert.Equalf(t, 0, status, "report:\n%s", out)
	})
}

// TestSpecFails gives the registry one wrong record or answer at a time
// and checks the run fails with a detail naming the fault, while the
// scenarios that do not read it still pass.
func TestSpecFails(t *testing.T) {
	rec := stubRecord(t)
	signed := rec.signedTXT(t, fixturePrivate(t, "ed25519-a-private"))
	otherAgent, outsideEntity, oldProfile := stubRecord(t), stubRecord(t), stubRecord(t)
	otherAgent.rec.KeyURI = "https://other." + stubZone + jwksPath
	outsideEntity.rec.EntityKeyURI = "https://other.test" + entityKeyPath
	oldProfile.rec.Version = "DNSid1"
	entityPrivate := fixturePrivate(t, "ed25519-a-private")
	cases := map[string]struct {
		stub   stubRegistrar
		ns     *stubNameserver // nil means the signed record
		detail string
		passed int
	}{
		"no record":             {ns: &stubNameserver{}, detail: "no TXT record at _dnsid." + stubFQDN + " through 127.0.0.1:", passed: 0},
		"two records":           {ns: &stubNameserver{txt: []string{signed, signed}}, detail: "_dnsid." + stubFQDN + " has 2 TXT records, want exactly one", passed: 0},
		"record does not parse": {ns: &stubNameserver{txt: []string{"nonsense"}}, detail: "the TXT record at _dnsid." + stubFQDN + " does not parse", passed: 0},
		"record of another agent": {ns: &stubNameserver{txt: []string{otherAgent.signedTXT(t, entityPrivate)}},
			detail: "does not validate for " + stubFQDN + ": dnsid: ku host \"other." + stubZone + "\" must equal identity FQDN", passed: 3},
		"ek outside gi": {ns: &stubNameserver{txt: []string{outsideEntity.signedTXT(t, entityPrivate)}},
			detail: `is on host "other.test", want the gi "example.test" or a name under it`, passed: 5},
		"old profile":           {ns: &stubNameserver{txt: []string{oldProfile.signedTXT(t, entityPrivate)}}, detail: `has v "DNSid1", want "dnsid-draft-01"`, passed: 6},
		"signed by another key": {ns: &stubNameserver{txt: []string{rec.signedTXT(t, fixturePrivate(t, "rfc8037-private"))}}, detail: "carries a signature that does not verify against the entity key", passed: 6},
		"padded signature": {ns: &stubNameserver{txt: []string{rec.withSignature(t, base64.URLEncoding.EncodeToString(ed25519.Sign(entityPrivate, rec.rec.CanonicalContent())))}},
			detail: "want bare base64url without padding", passed: 6},
		"short signature": {ns: &stubNameserver{txt: []string{rec.withSignature(t, base64.RawURLEncoding.EncodeToString([]byte("short")))}},
			detail: "carries a 5-byte signature, want 64", passed: 6},

		"ek document missing":    {stub: stubRegistrar{entityJWKS: answer{http.StatusNotFound, noDocument}}, detail: "returned HTTP 404 not_found: no such document on this host, want 200", passed: 4},
		"ek no keys":             {stub: stubRegistrar{entityJWKS: answer{http.StatusOK, `{"keys":[]}`}}, detail: "returned 0 signing keys, want exactly one", passed: 4},
		"ek is the ku key":       {stub: stubRegistrar{entityIsAgent: true}, detail: "returned the agent's operational key", passed: 4},
		"ku document missing":    {stub: stubRegistrar{jwks: answer{http.StatusNotFound, noDocument}}, detail: "GET " + jwksURL + " returned HTTP 404 not_found: no such document on this host, want 200", passed: 4},
		"ku two keys":            {stub: stubRegistrar{jwks: answer{http.StatusOK, `{"keys":[` + fixture(t, "ed25519-a") + `,` + fixture(t, "ed25519-b") + `]}`}}, detail: "returned 2 signing keys, want exactly one", passed: 4},
		"ku no kid":              {stub: stubRegistrar{jwksEdit: func(key map[string]any) { delete(key, "kid") }}, detail: "returned a key with no kid", passed: 4},
		"ku no alg":              {stub: stubRegistrar{jwksEdit: func(key map[string]any) { delete(key, "alg") }}, detail: "returned a key with no alg", passed: 4},
		"ku wrong content type":  {stub: stubRegistrar{jwksContentType: "text/plain"}, detail: `returned Content-Type "text/plain", want application/json`, passed: 4},
		"su document missing":    {stub: stubRegistrar{document: answer{http.StatusNotFound, notFound}}, detail: "returned HTTP 404 not_found: no agent at this name, want 200", passed: 6},
		"su unknown state":       {stub: stubRegistrar{document: answer{http.StatusOK, replace(document, `PROVISIONING`, `VERIFICATION`)}}, detail: `unknown agent status state "VERIFICATION"`, passed: 6},
		"su no lastTransitionAt": {stub: stubRegistrar{document: answer{http.StatusOK, replace(document, `,"lastTransitionAt":"2026-10-14T12:00:00Z"`, ``)}}, detail: "missing lastTransitionAt", passed: 6},
		"su reason while provisioning": {stub: stubRegistrar{document: answer{http.StatusOK, replace(document, `"state":"PROVISIONING",`, `"state":"PROVISIONING","revocationReason":"keyCompromise",`)}},
			detail: "a revocationReason for an agent in state PROVISIONING", passed: 6},
		"su wrong content type": {stub: stubRegistrar{documentType: "text/html"}, detail: `returned Content-Type "text/html", want application/json`, passed: 6},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if tc.ns == nil {
				tc.ns = &stubNameserver{txt: []string{signed}}
			}
			status, out := runSpec(t, specTarget(t, &tc.stub, tc.ns), "")
			assert.Equalf(t, 1, status, "report:\n%s", out)
			assert.Contains(t, out, tc.detail)
			assert.Contains(t, out, tally(7, tc.passed))
		})
	}
}

// TestSpecNeedsARecord checks what the Background says when the runner
// holds no record: no agent was named, or the lookup failed.
func TestSpecNeedsARecord(t *testing.T) {
	t.Run("no agent named", func(t *testing.T) {
		status, out := runSpec(t, specStub(t, &stubRegistrar{}).target(t), "")
		assert.Equalf(t, 1, status, "report:\n%s", out)
		assert.Contains(t, out, "the spec suite needs --agent-fqdn and --resolver")
		assert.Contains(t, out, tally(7, 0))
	})
	t.Run("no resolver", func(t *testing.T) {
		rec := (&conformance.Target{}).ResolveRecord(context.Background(), stubFQDN)
		assert.ErrorContains(t, rec.Err, "--resolver")
	})
	t.Run("resolver unreachable", func(t *testing.T) {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		require.NoError(t, err)
		closed := pc.LocalAddr().String()
		require.NoError(t, pc.Close())
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		rec := (&conformance.Target{Resolver: closed}).ResolveRecord(ctx, stubFQDN)
		require.Error(t, rec.Err)
		assert.Contains(t, rec.Err.Error(), "target_unreachable: resolving _dnsid."+stubFQDN+" through "+closed)
		target := specStub(t, &stubRegistrar{}).target(t)
		target.Record = rec
		status, out := runSpec(t, target, "@record-published")
		assert.Equalf(t, 1, status, "report:\n%s", out)
		assert.Contains(t, out, "target_unreachable")
	})
	t.Run("a record that appears after the first lookup is found", func(t *testing.T) {
		ns := signedRecord(t)
		ns.after = 2
		target := conformance.Target{Resolver: ns.serve(t)}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		rec := target.ResolveRecord(ctx, stubFQDN)
		require.NoError(t, rec.Err)
		assert.Equal(t, ns.txt, rec.Values)
		assert.Len(t, ns.queries(), 3, "two refusals and the answer")
	})
	t.Run("the name is asked again until the context ends", func(t *testing.T) {
		ns := &stubNameserver{}
		target := conformance.Target{Resolver: ns.serve(t)}
		ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
		defer cancel()
		rec := target.ResolveRecord(ctx, stubFQDN+".")
		assert.Equal(t, stubFQDN, rec.Agent, "the trailing dot is dropped")
		assert.ErrorContains(t, rec.Err, "no TXT record at _dnsid."+stubFQDN)
		assert.GreaterOrEqual(t, len(ns.queries()), 2, "asked more than once")
	})
}

// TestFetchModes checks the two ways Fetch reaches a published URL: with
// a resolver and no base URL the host is resolved through the resolver
// and dialled, as a relying party does; with a base URL the request goes
// there with the host in the Host header, and the resolver is not asked.
func TestFetchModes(t *testing.T) {
	stub := specStub(t, &stubRegistrar{})
	withBase := stub.target(t)
	ns := &stubNameserver{hosts: []string{stubFQDN}}
	resolver := ns.serve(t)
	_, port, err := net.SplitHostPort(strings.TrimPrefix(withBase.BaseURL, "http://"))
	require.NoError(t, err)
	ctx := context.Background()

	t.Run("resolver alone", func(t *testing.T) {
		target := conformance.Target{Resolver: resolver}
		status, header, body, err := target.Fetch(ctx, "http://"+stubFQDN+":"+port+jwksPath)
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, status)
		assert.Equal(t, "application/json", header.Get("Content-Type"))
		assert.Contains(t, string(body), `"keys"`)
		assert.Contains(t, ns.queries(), "A "+stubFQDN+".", "the host was resolved through the resolver")
		assert.Equal(t, stubFQDN+":"+port, stub.gotHost, "the request carried the URL's host")
	})
	t.Run("resolver alone, a name with no address", func(t *testing.T) {
		target := conformance.Target{Resolver: resolver}
		_, _, _, err := target.Fetch(ctx, "http://nobody."+stubZone+":"+port+jwksPath)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "target_unreachable")
	})
	t.Run("base URL and resolver", func(t *testing.T) {
		before := len(ns.queries())
		target := conformance.Target{BaseURL: withBase.BaseURL, Resolver: resolver}
		status, _, _, err := target.Fetch(ctx, jwksURL)
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, status)
		assert.Equal(t, stubFQDN, stub.gotHost, "the URL's host went in the Host header")
		assert.Len(t, ns.queries(), before, "the resolver was not asked")
	})
	t.Run("neither", func(t *testing.T) {
		_, _, _, err := (&conformance.Target{}).Fetch(ctx, jwksURL)
		assert.ErrorContains(t, err, "--base-url")
	})
}
