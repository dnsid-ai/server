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
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/dnsid-ai/server/conformance"
)

// Snapshot is the registry's state as it reports it at one moment: the
// routes and documents of Endpoints, the agent's record when the record
// route answered one, the signed TXT record when the signature route
// answered one, and what the resolver serves for the agent.
type Snapshot struct {
	Taken time.Time
	// Agent is the name the snapshot was read for, "" when no agent has
	// been registered yet, in which case only the routes that take no
	// agent are read.
	Agent string
	// Status is the agent's status as the status route reports it, or
	// "HTTP n" when the route answered anything but 200; "" without an
	// agent.
	Status    string
	Endpoints []Endpoint
	Record    *Record
	Signed    *SignedRecord
	// DNS is what the resolver serves for the agent, nil without a
	// resolver or an agent.
	DNS *DNS
}

// DNS is the agent's records as the resolver served them at Taken: the
// _dnsid TXT record and the address records at the agent's name.
type DNS struct {
	Resolver string
	Taken    time.Time
	TXT      Lookup
	A        Lookup
	AAAA     Lookup
	CNAME    Lookup
	// TXTMatchesSigned reports whether the one TXT record served equals
	// the value the signature route answered; false when either is
	// missing.
	TXTMatchesSigned bool
}

// Lookup is one query and its answer: the records found, NotFound when
// the resolver answered with none (NXDOMAIN or no data, which Go's
// resolver does not tell apart), or Err when the lookup did not complete.
type Lookup struct {
	Name     string
	Type     string
	Records  []string
	NotFound bool
	Err      error
}

// Resolver answers the DNS reads of a snapshot. *net.Resolver satisfies
// it, and Target.NetResolver is the one the runner's --resolver names.
type Resolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupIP(ctx context.Context, network, host string) ([]net.IP, error)
	LookupCNAME(ctx context.Context, host string) (string, error)
}

// Endpoint is one route or hosted document and what it answered.
type Endpoint struct {
	// Name is the spec tag the record names the document by (ku, ek, su,
	// lr) or the route (health, version, status, record, signature).
	Name   string
	Method string
	// URL is the URL as the registry published it or as requested.
	URL string
	// Host is the Host header the request carried when it differs from
	// the URL's, as a fetch of a published document does.
	Host   string
	Status int
	Header http.Header
	Body   []byte
	// Err is set when the request could not be made or answered.
	Err error
}

// Record is the agent's _dnsid record as the record route reports it:
// the canonical TXT value and its tags, parsed with dnsid-go.
type Record struct {
	TXT  string
	Tags map[string]string
	// Err is set when dnsid-go could not parse the TXT value.
	Err error
}

// SignedRecord is the TXT record the signature route answered: its
// owner name, TTL and signed value, with the value's tags as dnsid-go
// parses them.
type SignedRecord struct {
	Name  string
	TTL   int
	Value string
	Tags  map[string]string
	// Err is set when the answer did not carry exactly one TXT record at
	// _dnsid.<fqdn>, when dnsid-go could not parse or validate the value
	// for the agent, or when sg does not verify against the entity key
	// the ek document serves.
	Err error
}

// StateSource reads the registry's state for the state view. HTTPSource
// is the default; an in-process registry could satisfy it without the
// runner importing one.
type StateSource interface {
	Snapshot(ctx context.Context, agent string) Snapshot
}

// HTTPSource reads the state through the registry's own HTTP surface, as
// the steps do: the health and version routes, the agent's status, the
// documents the status names under publication_config, the record route
// and the signature route. Its Target is separate from the steps', so
// these requests are not recorded as a step's.
type HTTPSource struct {
	Target *conformance.Target
	// Resolver answers the DNS reads. Nil means the Target's, and no DNS
	// reads when the Target has no resolver.
	Resolver Resolver
}

// dnsTimeout bounds the four lookups of one snapshot, since a resolver
// that does not answer would otherwise hold the run for Go's retries.
const dnsTimeout = 5 * time.Second

// The reference API's routes, as this package sees them.
const (
	healthPath  = "/health"
	versionPath = "/version"
	agentsPath  = "/api/v1/agent/"
)

// Snapshot reads the state for agent, "" for none.
func (s *HTTPSource) Snapshot(ctx context.Context, agent string) Snapshot {
	snap := Snapshot{Taken: time.Now(), Agent: agent}
	snap.get(ctx, "health", healthPath, s.Target.Get)
	snap.get(ctx, "version", versionPath, s.Target.Get)
	if agent == "" {
		return snap
	}
	status := snap.get(ctx, "status", agentsPath+url.PathEscape(agent)+"/status", s.Target.Get)
	var detail struct {
		Status      string `json:"status"`
		Publication struct {
			KU     string `json:"ku_url"`
			EK     string `json:"ek_url"`
			SU     string `json:"status_url"`
			LogRef string `json:"log_ref"`
		} `json:"publication_config"`
	}
	if status.Status == http.StatusOK {
		_ = json.Unmarshal(status.Body, &detail)
		snap.Status = detail.Status
	} else if status.Err == nil {
		snap.Status = "HTTP " + strconv.Itoa(status.Status)
	} else {
		snap.Status = "unreachable"
	}
	pub := detail.Publication
	if pub.KU != "" {
		snap.get(ctx, "ku", pub.KU, s.Target.Fetch)
	}
	var signingKid string
	var entityKey ed25519.PublicKey
	if pub.EK != "" {
		ek := snap.get(ctx, "ek", pub.EK, s.Target.Fetch)
		signingKid, entityKey = firstSigningKey(ek.Body)
	}
	if pub.SU != "" {
		snap.get(ctx, "su", pub.SU, s.Target.Fetch)
	}
	if ref, err := c2sptlog.ParseReference(pub.LogRef); err == nil {
		snap.get(ctx, "lr", ref.LogPrefix+"/checkpoint", s.Target.Fetch)
	}
	record := snap.post(ctx, "record", agentsPath+url.PathEscape(agent)+"/record", map[string]string{"signingKid": signingKid}, s.Target)
	if record.Status == http.StatusOK {
		snap.Record = parseRecord(record.Body)
	}
	// The signature route ignores the body for a managed agent, whose
	// record the registry signs itself; an empty signature asks for it.
	signature := snap.post(ctx, "signature", agentsPath+url.PathEscape(agent)+"/signature", map[string]string{"signature": ""}, s.Target)
	if signature.Status == http.StatusAccepted {
		snap.Signed = parseSignedRecord(signature.Body, agent, entityKey)
	}
	if r := s.resolver(); r != nil {
		snap.DNS = readDNS(ctx, r, s.Target.Resolver, agent)
		if snap.Signed != nil && len(snap.DNS.TXT.Records) == 1 {
			snap.DNS.TXTMatchesSigned = snap.DNS.TXT.Records[0] == snap.Signed.Value
		}
	}
	return snap
}

// resolver is the Resolver the DNS reads go through, nil for none.
func (s *HTTPSource) resolver() Resolver {
	if s.Resolver != nil {
		return s.Resolver
	}
	if r := s.Target.NetResolver(); r != nil {
		return r
	}
	return nil
}

// readDNS asks r for the agent's records: the TXT at _dnsid.<agent> and
// the A, AAAA and CNAME at the agent's name, each absolute so that no
// search list applies. resolver is the address the lookups go to, named
// in an error in place of the one Go's resolver reports.
func readDNS(ctx context.Context, r Resolver, resolver, agent string) *DNS {
	ctx, cancel := context.WithTimeout(ctx, dnsTimeout)
	defer cancel()
	name := strings.TrimSuffix(agent, ".") + "."
	d := &DNS{Resolver: resolver, Taken: time.Now()}
	d.TXT = lookup("_dnsid."+name, "TXT", resolver, func() ([]string, error) {
		return r.LookupTXT(ctx, "_dnsid."+name)
	})
	d.A = lookup(name, "A", resolver, func() ([]string, error) {
		return ipStrings(r.LookupIP(ctx, "ip4", name))
	})
	d.AAAA = lookup(name, "AAAA", resolver, func() ([]string, error) {
		return ipStrings(r.LookupIP(ctx, "ip6", name))
	})
	d.CNAME = lookup(name, "CNAME", resolver, func() ([]string, error) {
		target, err := r.LookupCNAME(ctx, name)
		if err != nil {
			return nil, err
		}
		// Go's resolver answers a name that has address records but no
		// CNAME with the name itself, which is no CNAME record.
		if strings.EqualFold(strings.TrimSuffix(target, "."), strings.TrimSuffix(name, ".")) {
			return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
		}
		return []string{target}, nil
	})
	return d
}

// lookup runs one query and sorts its outcome into records, NotFound or
// an error naming resolver.
func lookup(name, typ, resolver string, query func() ([]string, error)) Lookup {
	l := Lookup{Name: strings.TrimSuffix(name, "."), Type: typ}
	records, err := query()
	var dnsErr *net.DNSError
	switch {
	case err == nil:
		l.Records = records
	case errors.As(err, &dnsErr) && dnsErr.IsNotFound:
		l.NotFound = true
	case errors.As(err, &dnsErr):
		l.Err = fmt.Errorf("through %s: %s", resolver, dnsErr.Err)
	default:
		l.Err = err
	}
	return l
}

func ipStrings(ips []net.IP, err error) ([]string, error) {
	if err != nil {
		return nil, err
	}
	out := make([]string, len(ips))
	for i, ip := range ips {
		out[i] = ip.String()
	}
	return out, nil
}

// post sends body as JSON to a route under the base URL and appends what
// it answered.
func (s *Snapshot) post(ctx context.Context, name, path string, body map[string]string, target *conformance.Target) Endpoint {
	raw, _ := json.Marshal(body)
	status, hdr, out, err := target.Post(ctx, path, raw)
	ep := Endpoint{Name: name, Method: http.MethodPost, URL: target.BaseURL + path, Status: status, Header: hdr, Body: out, Err: err}
	s.Endpoints = append(s.Endpoints, ep)
	return ep
}

// get reads one route or document through fetch, Target.Get for a path
// under the base URL or Target.Fetch for a published URL, and appends it.
func (s *Snapshot) get(ctx context.Context, name, target string, fetch func(context.Context, string) (int, http.Header, []byte, error)) Endpoint {
	status, hdr, body, err := fetch(ctx, target)
	ep := Endpoint{Name: name, Method: http.MethodGet, URL: target, Status: status, Header: hdr, Body: body, Err: err}
	if u, perr := url.Parse(target); perr == nil && u.Host != "" {
		ep.Host = u.Host
	}
	s.Endpoints = append(s.Endpoints, ep)
	return ep
}

// firstSigningKey returns the kid and the Ed25519 public key of the
// first signing key of a JWKS body: "" and nil when the body is not a
// JWKS, and nil for a key that is not Ed25519.
func firstSigningKey(body []byte) (string, ed25519.PublicKey) {
	set, err := dnsid.ParseJWKS(body)
	if err != nil {
		return "", nil
	}
	keys := set.SigningKeys()
	if len(keys) == 0 {
		return "", nil
	}
	var pub ed25519.PublicKey
	if err := jwk.Export(keys[0].Raw(), &pub); err != nil {
		return keys[0].Kid(), nil
	}
	return keys[0].Kid(), pub
}

// parseRecord reads the record route's answer: the canonical TXT value
// under canonicalContent, parsed with dnsid-go into its tags.
func parseRecord(body []byte) *Record {
	var resp struct {
		Canonical string `json:"canonicalContent"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return &Record{Err: err}
	}
	rec := &Record{TXT: resp.Canonical}
	parsed, err := dnsid.ParseUnsignedCanonical(resp.Canonical)
	if err != nil {
		rec.Err = err
		return rec
	}
	rec.Tags = parsed.Tags()
	return rec
}

// parseSignedRecord reads the signature route's answer: the one record
// named _dnsid.<fqdn>. under records, beside which a registry may
// publish the agent's address record, its value parsed and validated
// for agent with dnsid-go, and its sg verified against entityKey when
// one was served.
func parseSignedRecord(body []byte, agent string, entityKey ed25519.PublicKey) *SignedRecord {
	var resp struct {
		Records []struct {
			Name  string `json:"name"`
			TTL   int    `json:"ttl"`
			Value string `json:"value"`
		} `json:"records"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return &SignedRecord{Err: err}
	}
	name := "_dnsid." + agent + "."
	var txt []int
	for i, r := range resp.Records {
		if r.Name == name {
			txt = append(txt, i)
		}
	}
	if len(txt) != 1 {
		return &SignedRecord{Err: fmt.Errorf("%d records named %s, want exactly one", len(txt), name)}
	}
	r := resp.Records[txt[0]]
	signed := &SignedRecord{Name: r.Name, TTL: r.TTL, Value: r.Value}
	rec, err := dnsid.ParseTXTRecord(r.Value)
	if err != nil {
		signed.Err = err
		return signed
	}
	signed.Tags = rec.Tags()
	if err := rec.Validate(agent); err != nil {
		signed.Err = err
		return signed
	}
	signed.Err = verifySignature(rec, entityKey)
	return signed
}

// verifySignature checks that rec's sg is a bare Ed25519 signature over
// its canonical content by entityKey, as dnsid-go's verifier does.
func verifySignature(rec *dnsid.TXTRecord, entityKey ed25519.PublicKey) error {
	if entityKey == nil {
		return errors.New("sg not verified: the ek document served no Ed25519 key")
	}
	sig, err := base64.RawURLEncoding.DecodeString(rec.Signature)
	if err != nil {
		return fmt.Errorf("sg is not base64url: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("sg is %d bytes, want %d", len(sig), ed25519.SignatureSize)
	}
	if !ed25519.Verify(entityKey, rec.CanonicalContent(), sig) {
		return errors.New("sg does not verify against the entity key")
	}
	return nil
}
