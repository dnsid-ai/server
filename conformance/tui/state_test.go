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

package tui

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/conformance"
)

const (
	stubAgent     = "a.test"
	stubEntityKey = `{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","kid":"entity","alg":"EdDSA"}`
)

// stubRecord is the agent's record as the stub builds it with dnsid-go.
func stubRecord() *dnsid.TXTRecord {
	return &dnsid.TXTRecord{
		Version:      dnsid.DefaultPublishProfile,
		GovernanceID: "registry.test",
		EntityKeyURI: "https://registry.test/.well-known/dnsid/entity.jwks",
		KeyURI:       "https://a.test/.well-known/jwks.json",
		LogRef:       "c2sp-tlog:public:https://test/tlog#c3RyZWFt",
		StatusURI:    "https://test/.well-known/dnsid/status/a.test",
	}
}

// fixturePrivate reads an Ed25519 private key from the runner's own copy
// of the test keys, since the runner never imports server code.
func fixturePrivate(t *testing.T, name string) ed25519.PrivateKey {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "keys", name+".json"))
	require.NoError(t, err)
	var key struct {
		D string `json:"d"`
	}
	require.NoError(t, json.Unmarshal(raw, &key))
	seed, err := base64.RawURLEncoding.DecodeString(key.D)
	require.NoError(t, err)
	require.Len(t, seed, ed25519.SeedSize)
	return ed25519.NewKeyFromSeed(seed)
}

// signedValue is the stub's record signed by priv, as the signature
// route answers it.
func signedValue(t *testing.T, priv ed25519.PrivateKey) string {
	t.Helper()
	rec := stubRecord()
	sig := ed25519.Sign(priv, rec.CanonicalContent())
	value, err := rec.WithSignature(base64.RawURLEncoding.EncodeToString(sig)).MarshalTXT()
	require.NoError(t, err)
	return value
}

// stubRegistry answers what the HTTP source reads: the routes on the
// base URL, the operational key on the agent's host, the entity key (the
// RFC 8037 key, on registry.test since gi needs two labels), the record route with a canonical record built with
// dnsid-go, and the signature route with that record signed by the
// entity key. The status document and the log answer 404, as a registry
// that lacks them.
func stubRegistry(t *testing.T) *httptest.Server {
	t.Helper()
	canonical := string(stubRecord().CanonicalContent())
	signed := signedValue(t, fixturePrivate(t, "rfc8037-private"))
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("GET /version", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"version":"test"}`))
	})
	mux.HandleFunc("GET /api/v1/agent/{fqdn}/status", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("fqdn") != stubAgent {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = fmt.Fprintf(w, `{"id":%q,"status":"VERIFIED","publication_config":{"ku_url":"https://a.test/.well-known/jwks.json","ek_url":"https://registry.test/.well-known/dnsid/entity.jwks","status_url":"https://test/.well-known/dnsid/status/a.test","log_ref":"c2sp-tlog:public:https://test/tlog#c3RyZWFt","governance_id":"registry.test"}}`, stubAgent)
	})
	mux.HandleFunc("GET /.well-known/dnsid/entity.jwks", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"keys":[` + stubEntityKey + `]}`))
	})
	mux.HandleFunc("POST /api/v1/agent/{fqdn}/record", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			SigningKid string `json:"signingKid"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		_ = json.NewEncoder(w).Encode(map[string]any{"fqdn": stubAgent, "canonicalContent": canonical, "signingKid": req.SigningKid, "tags": map[string]string{}})
	})
	mux.HandleFunc("POST /api/v1/agent/{fqdn}/signature", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("fqdn") != stubAgent {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{"fqdn": stubAgent, "status": "publishing", "records": []map[string]any{{"name": "_dnsid.a.test.", "type": "TXT", "ttl": 300, "value": signed}}})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"not_found"}`))
	})
	byHost := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.EqualFold(strings.TrimSuffix(r.Host, "."), stubAgent) && r.URL.Path == "/.well-known/jwks.json" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"keys":[]}`))
			return
		}
		mux.ServeHTTP(w, r)
	})
	srv := httptest.NewServer(byHost)
	t.Cleanup(srv.Close)
	return srv
}

func TestHTTPSourceReadsTheRoutesWithoutAnAgent(t *testing.T) {
	srv := stubRegistry(t)
	source := &HTTPSource{Target: &conformance.Target{BaseURL: srv.URL}}
	snap := source.Snapshot(context.Background(), "")
	require.Len(t, snap.Endpoints, 2)
	assert.Equal(t, "health", snap.Endpoints[0].Name)
	assert.Equal(t, http.StatusOK, snap.Endpoints[0].Status)
	assert.Equal(t, "version", snap.Endpoints[1].Name)
	assert.Nil(t, snap.Record)
	assert.Empty(t, snap.Status)
	assert.False(t, snap.Taken.IsZero())
}

func TestHTTPSourceFollowsTheAgentsDocuments(t *testing.T) {
	srv := stubRegistry(t)
	source := &HTTPSource{Target: &conformance.Target{BaseURL: srv.URL}}
	snap := source.Snapshot(context.Background(), stubAgent)
	byName := map[string]Endpoint{}
	var names []string
	for _, ep := range snap.Endpoints {
		byName[ep.Name] = ep
		names = append(names, ep.Name)
	}
	assert.Equal(t, []string{"health", "version", "status", "ku", "ek", "su", "lr", "record", "signature"}, names)
	assert.Equal(t, http.StatusOK, byName["status"].Status)
	assert.Equal(t, "VERIFIED", snap.Status)
	assert.Equal(t, "https://a.test/.well-known/jwks.json", byName["ku"].URL)
	assert.Equal(t, "a.test", byName["ku"].Host)
	assert.Equal(t, http.StatusOK, byName["ku"].Status, "fetched on the agent's host")
	assert.Equal(t, http.StatusOK, byName["ek"].Status)
	assert.Equal(t, http.StatusNotFound, byName["su"].Status)
	assert.Equal(t, "https://test/tlog/checkpoint", byName["lr"].URL)
	assert.Equal(t, http.StatusNotFound, byName["lr"].Status)
	assert.Equal(t, http.MethodPost, byName["record"].Method)
	assert.Equal(t, http.StatusOK, byName["record"].Status)
	assert.Contains(t, string(byName["record"].Body), `"signingKid":"entity"`, "the entity key's kid is sent")

	require.NotNil(t, snap.Record)
	require.NoError(t, snap.Record.Err)
	assert.Equal(t, dnsid.DefaultPublishProfile, snap.Record.Tags["v"])
	assert.Equal(t, "registry.test", snap.Record.Tags["gi"])
	assert.Equal(t, "https://a.test/.well-known/jwks.json", snap.Record.Tags["ku"])
	assert.Equal(t, "https://registry.test/.well-known/dnsid/entity.jwks", snap.Record.Tags["ek"])
	assert.Equal(t, "https://test/.well-known/dnsid/status/a.test", snap.Record.Tags["su"])
	assert.Equal(t, "c2sp-tlog:public:https://test/tlog#c3RyZWFt", snap.Record.Tags["lr"])
	assert.Equal(t, []string{"v", "gi", "ku", "ek", "su", "lr"}, orderedTags(snap.Record.Tags))

	assert.Equal(t, http.MethodPost, byName["signature"].Method)
	assert.Equal(t, http.StatusAccepted, byName["signature"].Status)
	require.NotNil(t, snap.Signed)
	require.NoError(t, snap.Signed.Err, "sg verifies against the served entity key")
	assert.Equal(t, "_dnsid.a.test.", snap.Signed.Name)
	assert.Equal(t, 300, snap.Signed.TTL)
	assert.True(t, strings.HasPrefix(snap.Signed.Value, "v=dnsid-draft-01;"), snap.Signed.Value)
	assert.NotEmpty(t, snap.Signed.Tags["sg"])
	assert.Equal(t, []string{"v", "gi", "ku", "ek", "su", "lr", "sg"}, orderedTags(snap.Signed.Tags))
}

func TestParseSignedRecordReportsWhatIsWrong(t *testing.T) {
	entity := fixturePrivate(t, "rfc8037-private")
	other := fixturePrivate(t, "ed25519-a-private")
	answer := func(records ...string) []byte {
		var out []map[string]any
		for _, v := range records {
			out = append(out, map[string]any{"name": "_dnsid.a.test.", "type": "TXT", "ttl": 300, "value": v})
		}
		body, err := json.Marshal(map[string]any{"fqdn": stubAgent, "status": "publishing", "records": out})
		require.NoError(t, err)
		return body
	}
	good := signedValue(t, entity)
	pub, ok := entity.Public().(ed25519.PublicKey)
	require.True(t, ok)

	signed := parseSignedRecord(answer(good), stubAgent, pub)
	require.NoError(t, signed.Err)
	assert.Equal(t, good, signed.Value)

	assert.ErrorContains(t, parseSignedRecord([]byte(`not json`), stubAgent, pub).Err, "invalid character")
	assert.ErrorContains(t, parseSignedRecord(answer(), stubAgent, pub).Err, "0 records named _dnsid.a.test., want exactly one")
	assert.ErrorContains(t, parseSignedRecord(answer(good, good), stubAgent, pub).Err, "2 records named _dnsid.a.test., want exactly one")
	withAddress, err := json.Marshal(map[string]any{"fqdn": stubAgent, "status": "publishing", "records": []map[string]any{
		{"name": "a.test.", "type": "A", "ttl": 300, "value": "127.0.0.1"},
		{"name": "_dnsid.a.test.", "type": "TXT", "ttl": 300, "value": good},
	}})
	require.NoError(t, err)
	beside := parseSignedRecord(withAddress, stubAgent, pub)
	require.NoError(t, beside.Err, "an address record beside the TXT record is not looked at")
	assert.Equal(t, good, beside.Value)
	bad := parseSignedRecord(answer("v=dnsid1"), stubAgent, pub)
	assert.Error(t, bad.Err, "dnsid-go refuses the value")
	assert.Equal(t, "v=dnsid1", bad.Value)
	assert.ErrorContains(t, parseSignedRecord(answer(good), "b.test", pub).Err, "b.test", "validated for the agent")
	assert.Error(t, parseSignedRecord(answer(string(stubRecord().CanonicalContent())), stubAgent, pub).Err, "a record without sg does not validate")
	assert.ErrorContains(t, parseSignedRecord(answer(signedValue(t, other)), stubAgent, pub).Err, "does not verify against the entity key")
	assert.ErrorContains(t, parseSignedRecord(answer(good), stubAgent, nil).Err, "served no Ed25519 key")
	withSig := parseSignedRecord(answer(signedValue(t, other)), stubAgent, pub)
	assert.NotEmpty(t, withSig.Tags["sg"], "the tags are kept even when sg does not verify")
}

func TestHTTPSourceReportsAStatusRouteThatDoesNotAnswer200(t *testing.T) {
	srv := stubRegistry(t)
	source := &HTTPSource{Target: &conformance.Target{BaseURL: srv.URL}}
	snap := source.Snapshot(context.Background(), "b.test")
	assert.Equal(t, "HTTP 404", snap.Status)
}

func TestHTTPSourceNamesAnUnreachableTarget(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	source := &HTTPSource{Target: &conformance.Target{BaseURL: url}}
	snap := source.Snapshot(context.Background(), "")
	require.Len(t, snap.Endpoints, 2)
	assert.ErrorContains(t, snap.Endpoints[0].Err, "target_unreachable")
	assert.Equal(t, "unreachable", source.Snapshot(context.Background(), stubAgent).Status)
}

func TestParseRecordReportsWhatDnsidGoRefuses(t *testing.T) {
	rec := parseRecord([]byte(`{"canonicalContent":"v=dnsid1"}`))
	assert.Error(t, rec.Err)
	assert.Equal(t, "v=dnsid1", rec.TXT)
	assert.Nil(t, rec.Tags)
	assert.Error(t, parseRecord([]byte(`not json`)).Err)
}

// The runner's resolver is what the DNS reads go through by default.
var _ Resolver = (*net.Resolver)(nil)

// fakeResolver answers from its maps and reports a name it does not hold
// as not found, as Go's resolver does for NXDOMAIN and for no data.
// err, when set, fails every lookup.
type fakeResolver struct {
	txt   map[string][]string
	ip4   map[string][]net.IP
	ip6   map[string][]net.IP
	cname map[string]string
	err   error
	asked []string
}

func notFound(name string) error {
	return &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func (f *fakeResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	f.asked = append(f.asked, "TXT "+name)
	if f.err != nil {
		return nil, f.err
	}
	if v, ok := f.txt[name]; ok {
		return v, nil
	}
	return nil, notFound(name)
}

func (f *fakeResolver) LookupIP(_ context.Context, network, host string) ([]net.IP, error) {
	f.asked = append(f.asked, network+" "+host)
	if f.err != nil {
		return nil, f.err
	}
	table := f.ip4
	if network == "ip6" {
		table = f.ip6
	}
	if v, ok := table[host]; ok {
		return v, nil
	}
	return nil, notFound(host)
}

func (f *fakeResolver) LookupCNAME(_ context.Context, host string) (string, error) {
	f.asked = append(f.asked, "CNAME "+host)
	if f.err != nil {
		return "", f.err
	}
	if v, ok := f.cname[host]; ok {
		return v, nil
	}
	return "", notFound(host)
}

func TestHTTPSourceReadsTheDNSRecords(t *testing.T) {
	srv := stubRegistry(t)
	signed := signedValue(t, fixturePrivate(t, "rfc8037-private"))
	resolver := &fakeResolver{
		txt:   map[string][]string{"_dnsid.a.test.": {signed}},
		ip4:   map[string][]net.IP{"a.test.": {net.ParseIP("127.0.0.1")}},
		ip6:   map[string][]net.IP{"a.test.": {net.ParseIP("2001:db8::10")}},
		cname: map[string]string{},
	}
	source := &HTTPSource{Target: &conformance.Target{BaseURL: srv.URL, Resolver: "127.0.0.1:5353"}, Resolver: resolver}

	snap := source.Snapshot(context.Background(), stubAgent)
	require.NotNil(t, snap.DNS)
	d := snap.DNS
	assert.Equal(t, []string{"TXT _dnsid.a.test.", "ip4 a.test.", "ip6 a.test.", "CNAME a.test."}, resolver.asked, "absolute names, so no search list applies")
	assert.Equal(t, "127.0.0.1:5353", d.Resolver)
	assert.False(t, d.Taken.Before(snap.Taken))
	assert.Equal(t, Lookup{Name: "_dnsid.a.test", Type: "TXT", Records: []string{signed}}, d.TXT)
	assert.Equal(t, Lookup{Name: "a.test", Type: "A", Records: []string{"127.0.0.1"}}, d.A)
	assert.Equal(t, Lookup{Name: "a.test", Type: "AAAA", Records: []string{"2001:db8::10"}}, d.AAAA)
	assert.Equal(t, Lookup{Name: "a.test", Type: "CNAME", NotFound: true}, d.CNAME)
	require.NotNil(t, snap.Signed)
	assert.True(t, d.TXTMatchesSigned, "the TXT served is the one the signature route answered")

	resolver.cname["a.test."] = "a.test."
	assert.Equal(t, Lookup{Name: "a.test", Type: "CNAME", NotFound: true}, source.Snapshot(context.Background(), stubAgent).DNS.CNAME, "the name itself as its canonical name is no CNAME")

	resolver.cname["a.test."] = "ingress.test."
	resolver.txt["_dnsid.a.test."] = []string{"v=dnsid-draft-01;stale"}
	d = source.Snapshot(context.Background(), stubAgent).DNS
	assert.Equal(t, []string{"ingress.test."}, d.CNAME.Records)
	assert.Equal(t, []string{"v=dnsid-draft-01;stale"}, d.TXT.Records)
	assert.False(t, d.TXTMatchesSigned, "a different TXT")

	resolver.txt["_dnsid.a.test."] = []string{signed, signed}
	assert.False(t, source.Snapshot(context.Background(), stubAgent).DNS.TXTMatchesSigned, "two TXT records")

	resolver.txt, resolver.ip4, resolver.ip6, resolver.cname = nil, nil, nil, nil
	d = source.Snapshot(context.Background(), stubAgent).DNS
	for _, l := range []Lookup{d.TXT, d.A, d.AAAA, d.CNAME} {
		assert.True(t, l.NotFound, l.Type)
		assert.Empty(t, l.Records, l.Type)
		assert.NoError(t, l.Err, l.Type)
	}
	assert.False(t, d.TXTMatchesSigned, "nothing served")

	resolver.err = &net.DNSError{Err: "read udp 127.0.0.1:4242->127.0.0.1:5353: read: connection refused", Name: "a.test.", Server: "127.0.0.53:53"}
	d = source.Snapshot(context.Background(), stubAgent).DNS
	assert.False(t, d.TXT.NotFound)
	assert.EqualError(t, d.TXT.Err, "through 127.0.0.1:5353: read udp 127.0.0.1:4242->127.0.0.1:5353: read: connection refused", "names the runner's resolver, not the system's")
	assert.EqualError(t, d.CNAME.Err, "through 127.0.0.1:5353: read udp 127.0.0.1:4242->127.0.0.1:5353: read: connection refused")

	resolver.err = context.DeadlineExceeded
	assert.ErrorIs(t, source.Snapshot(context.Background(), stubAgent).DNS.A.Err, context.DeadlineExceeded, "an error that is not a DNS error is kept as it is")
}

func TestHTTPSourceReadsNoDNSWithoutAResolverOrAnAgent(t *testing.T) {
	srv := stubRegistry(t)
	assert.Nil(t, (&HTTPSource{Target: &conformance.Target{BaseURL: srv.URL}}).Snapshot(context.Background(), stubAgent).DNS, "no resolver")
	resolver := &fakeResolver{}
	source := &HTTPSource{Target: &conformance.Target{BaseURL: srv.URL, Resolver: "127.0.0.1:5353"}, Resolver: resolver}
	assert.Nil(t, source.Snapshot(context.Background(), "").DNS, "no agent")
	assert.Empty(t, resolver.asked)
}

func TestHTTPSourceDefaultsToTheTargetsResolver(t *testing.T) {
	srv := stubRegistry(t)
	// A resolver nothing listens on, so the lookups fail at once and name it.
	source := &HTTPSource{Target: &conformance.Target{BaseURL: srv.URL, Resolver: "127.0.0.1:1"}}
	d := source.Snapshot(context.Background(), stubAgent).DNS
	require.NotNil(t, d)
	assert.Equal(t, "127.0.0.1:1", d.Resolver)
	require.Error(t, d.TXT.Err)
	assert.Contains(t, d.TXT.Err.Error(), "through 127.0.0.1:1:")
	assert.False(t, d.TXTMatchesSigned)
}
