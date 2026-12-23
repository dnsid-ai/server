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

// Package namecom is the DNS provider plugin that publishes into a domain
// hosted at Name.com, over its CORE v1 API. Name.com holds records per
// registered domain, so a held zone is the domain or a name under it.
package namecom

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dnsid-ai/server/components/dns"
	"github.com/dnsid-ai/server/config"
	"github.com/dnsid-ai/server/registry"
)

// Config is the namecom plugin's dns block of the configuration file
// (ADR 0003). The composition root decodes the block into it.
type Config struct {
	dns.Config `yaml:",inline"`
	// URL is the API's address. Empty means DefaultURL.
	URL string `yaml:"url"`
	// Username is the Name.com account's username.
	Username string `yaml:"username"`
	// Token is the account's API token.
	Token config.Secret `yaml:"token"`
	// Domain is the Name.com domain every held zone is at or under. Empty
	// means the configured zone.
	Domain string `yaml:"domain"`
}

// DefaultURL is Name.com's production API.
const DefaultURL = "https://api.name.com"

// MinTTL is the lowest TTL Name.com accepts.
const MinTTL = 300 * time.Second

// perPage is the most records Name.com returns in one page of a list.
const perPage = 1000

// errorBodyLimit bounds how much of an error answer is read for its message.
const errorBodyLimit = 64 << 10

// Provider implements registry.DNSProvider over one Name.com domain, and is
// safe for concurrent use. An agent's records are the TXT at _dnsid.<fqdn>
// and the A, AAAA or CNAME at <fqdn>; every other record is left alone.
type Provider struct {
	url      string
	username string
	token    string
	domain   string
	zones    map[string]bool
	ttl      time.Duration

	// mu serialises Publish and Remove, each a list then writes.
	mu sync.Mutex
}

// New returns a provider over the Name.com domain at url, empty meaning
// DefaultURL, holding zones, each at or under the domain. Every record is
// published with ttl; zero means dns.DefaultTTL, and one under MinTTL is
// refused.
func New(url, username, token, domain string, zones []string, ttl time.Duration) (*Provider, error) {
	domain = dns.Normalize(domain)
	switch {
	case username == "":
		return nil, errors.New("namecom: a username is required")
	case token == "":
		return nil, errors.New("namecom: a token is required")
	case domain == "":
		return nil, errors.New("namecom: a domain is required")
	}
	ttl = cmp.Or(ttl, dns.DefaultTTL)
	if ttl < MinTTL {
		return nil, fmt.Errorf("namecom: a TTL of %s is under Name.com's minimum of %s", ttl, MinTTL)
	}
	p := &Provider{
		url:      strings.TrimSuffix(cmp.Or(url, DefaultURL), "/"),
		username: username,
		token:    token,
		domain:   domain,
		zones:    make(map[string]bool, len(zones)),
		ttl:      ttl,
	}
	for _, zone := range zones {
		zone = dns.Normalize(zone)
		if !within(zone, domain) {
			return nil, fmt.Errorf("namecom: zone %s is not at or under the domain %s", zone, domain)
		}
		p.zones[zone] = true
	}
	return p, nil
}

// HasZone implements registry.DNSProvider. A zone the provider was not
// given is not held, and asks nothing; for one it was, Name.com is asked
// whether the account has the domain, and a domain it holds only as a host
// in another is an error.
func (p *Provider) HasZone(ctx context.Context, zone string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if !p.zones[dns.Normalize(zone)] {
		return false, nil
	}
	var out struct {
		DomainName string `json:"domainName"`
	}
	err := p.do(ctx, http.MethodGet, p.domainPath(), nil, &out)
	var api *apiError
	if errors.As(err, &api) && api.status == http.StatusNotFound {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if got := dns.Normalize(out.DomainName); got != p.domain {
		return false, fmt.Errorf("namecom: %s is a host in the Name.com domain %s; set domain to %s", p.domain, got, got)
	}
	return true, nil
}

// Publish implements registry.DNSProvider. It changes only the records
// that differ, deleting before it creates so a CNAME never meets an A, and
// refuses an address record at fqdn with no _dnsid TXT, as the operator's.
func (p *Provider) Publish(ctx context.Context, zone, fqdn string, records []registry.Record) error {
	zone, fqdn, records, err := dns.Check(ctx, zone, fqdn, records)
	if err != nil {
		return err
	}
	if !p.zones[zone] {
		return fmt.Errorf("%w: %s", registry.ErrZoneNotHeld, zone)
	}
	hasTXT := false
	for i, r := range records {
		if !owned(fqdn, r.Name, r.Type) {
			return fmt.Errorf("namecom: %s %s is not one of the agent's records", r.Name, r.Type)
		}
		hasTXT = hasTXT || r.Type == "TXT"
		records[i].TTL = p.ttl
	}
	if !hasTXT {
		return fmt.Errorf("namecom: an address record for %s needs the agent's _dnsid TXT beside it", fqdn)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	all, err := p.list(ctx)
	if err != nil {
		return err
	}
	old, foreign := agentRecords(fqdn, all)
	if len(foreign) > 0 {
		held := make([]string, len(foreign))
		for i, r := range foreign {
			held[i] = r.Type + " " + r.Answer
		}
		return fmt.Errorf("namecom: %s holds %s, which this server did not write; delete it by hand to publish an agent there", fqdn, strings.Join(held, " and "))
	}
	updates, deletes, creates := diff(old, records)
	slices.SortStableFunc(deletes, func(a, b record) int { return txtLast(a.Type, b.Type) })
	slices.SortStableFunc(creates, func(a, b registry.Record) int { return -txtLast(a.Type, b.Type) })
	for _, r := range deletes {
		if err := p.delete(ctx, r); err != nil {
			return err
		}
	}
	for _, u := range updates {
		if err := p.do(ctx, http.MethodPut, p.recordPath(u.id), p.body(u.record), nil); err != nil {
			return err
		}
	}
	for _, r := range creates {
		if err := p.do(ctx, http.MethodPost, p.domainPath()+"/records", p.body(r), nil); err != nil {
			return err
		}
	}
	return nil
}

// Remove implements registry.DNSProvider. It deletes the _dnsid TXT last,
// and leaves an address record that has no TXT beside it.
func (p *Provider) Remove(ctx context.Context, zone, fqdn string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	zone, fqdn = dns.Normalize(zone), dns.Normalize(fqdn)
	if !p.zones[zone] {
		return fmt.Errorf("%w: %s", registry.ErrZoneNotHeld, zone)
	}
	if !within(fqdn, zone) {
		return fmt.Errorf("namecom: %s is not at or under %s", fqdn, zone)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	all, err := p.list(ctx)
	if err != nil {
		return err
	}
	old, _ := agentRecords(fqdn, all)
	slices.SortStableFunc(old, func(a, b record) int { return txtLast(a.Type, b.Type) })
	for _, r := range old {
		if err := p.delete(ctx, r); err != nil {
			return err
		}
	}
	return nil
}

// agentRecords splits the records at the agent's names into the agent's
// and foreign: an address record with no _dnsid TXT beside it is foreign.
func agentRecords(fqdn string, all []record) (mine, foreign []record) {
	hasTXT := false
	for _, r := range all {
		if owned(fqdn, r.name(), r.Type) {
			mine = append(mine, r)
			hasTXT = hasTXT || r.Type == "TXT"
		}
	}
	if !hasTXT {
		return nil, mine
	}
	return mine, nil
}

// txtLast orders a TXT after any other type, so the agent's _dnsid TXT is
// created first and deleted last.
func txtLast(a, b string) int {
	rank := func(t string) int {
		if t == "TXT" {
			return 1
		}
		return 0
	}
	return rank(a) - rank(b)
}

// Lookup returns every record in the domain at the owner name except an
// NS or SOA at the domain's or a held zone's apex, so a test can see what
// was published.
func (p *Provider) Lookup(ctx context.Context, name string) ([]registry.Record, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	name = dns.Normalize(name)
	all, err := p.list(ctx)
	if err != nil {
		return nil, err
	}
	apex := p.zones[name] || name == p.domain
	var out []registry.Record
	for _, r := range all {
		if r.name() != name || apex && (r.Type == "NS" || r.Type == "SOA") {
			continue
		}
		out = append(out, registry.Record{Name: name, Type: r.Type, TTL: time.Duration(r.TTL) * time.Second, Value: r.Answer})
	}
	return out, nil
}

// owned reports whether a record of the type at name is one of the
// agent's: the TXT at _dnsid.<fqdn>, or an A, AAAA or CNAME at <fqdn>.
func owned(fqdn, name, rrtype string) bool {
	switch name {
	case "_dnsid." + fqdn:
		return rrtype == "TXT"
	case fqdn:
		return rrtype == "A" || rrtype == "AAAA" || rrtype == "CNAME"
	}
	return false
}

// update is a record overwritten in place.
type update struct {
	id     int
	record registry.Record
}

// diff compares the agent's records in the domain with the records asked
// for. A record already there with the same type, value and TTL is kept;
// one of the same name and type is updated in place; the rest of the old
// are deleted and the rest of the new created.
func diff(old []record, want []registry.Record) (updates []update, deletes []record, creates []registry.Record) {
	kept := make([]bool, len(old))
	var rest []registry.Record
	for _, w := range want {
		i := index(old, kept, func(r record) bool { return r.sameNameType(w) && r.answers(w) && r.TTL == seconds(w.TTL) })
		if i < 0 {
			rest = append(rest, w)
			continue
		}
		kept[i] = true
	}
	for _, w := range rest {
		i := index(old, kept, func(r record) bool { return r.sameNameType(w) })
		if i < 0 {
			creates = append(creates, w)
			continue
		}
		kept[i] = true
		updates = append(updates, update{id: old[i].ID, record: w})
	}
	for i, r := range old {
		if !kept[i] {
			deletes = append(deletes, r)
		}
	}
	return updates, deletes, creates
}

// index is the first record of old not yet kept that match accepts, or -1.
func index(old []record, kept []bool, match func(record) bool) int {
	for i, r := range old {
		if !kept[i] && match(r) {
			return i
		}
	}
	return -1
}

// seconds is d in whole seconds, rounded up.
func seconds(d time.Duration) int {
	return int((d + time.Second - 1) / time.Second)
}

// within reports whether name is parent or a name under it.
func within(name, parent string) bool {
	return name == parent || strings.HasSuffix(name, "."+parent)
}

// record is a record as the Name.com API spells it.
type record struct {
	ID     int    `json:"id,omitempty"`
	Host   string `json:"host"`
	FQDN   string `json:"fqdn,omitempty"`
	Type   string `json:"type"`
	Answer string `json:"answer"`
	TTL    int    `json:"ttl"`
}

// name is the record's owner, normalised.
func (r record) name() string {
	return dns.Normalize(r.FQDN)
}

// sameNameType reports whether r has w's name and type.
func (r record) sameNameType(w registry.Record) bool {
	return r.name() == w.Name && r.Type == w.Type
}

// answers reports whether r holds w's value; a CNAME's target is compared
// as a name, with or without its trailing dot.
func (r record) answers(w registry.Record) bool {
	if r.Type == "CNAME" {
		return dns.Normalize(r.Answer) == dns.Normalize(w.Value)
	}
	return r.Answer == w.Value
}

// body is the record as Publish sends it, its host relative to the domain.
func (p *Provider) body(r registry.Record) record {
	host := ""
	if r.Name != p.domain {
		host = strings.TrimSuffix(r.Name, "."+p.domain)
	}
	return record{Host: host, Type: r.Type, Answer: r.Value, TTL: seconds(r.TTL)}
}

// list returns every record in the domain, page by page.
func (p *Provider) list(ctx context.Context) ([]record, error) {
	var all []record
	for page := 1; page != 0; {
		var out struct {
			Records  []record `json:"records"`
			NextPage int      `json:"nextPage"`
		}
		path := p.domainPath() + "/records?perPage=" + strconv.Itoa(perPage) + "&page=" + strconv.Itoa(page)
		if err := p.do(ctx, http.MethodGet, path, nil, &out); err != nil {
			return nil, err
		}
		all = append(all, out.Records...)
		page = out.NextPage
	}
	return all, nil
}

// delete deletes the record; one already gone counts as deleted.
func (p *Provider) delete(ctx context.Context, r record) error {
	err := p.do(ctx, http.MethodDelete, p.recordPath(r.ID), nil, nil)
	var api *apiError
	if errors.As(err, &api) && api.status == http.StatusNotFound {
		return nil
	}
	return err
}

func (p *Provider) domainPath() string {
	return "/core/v1/domains/" + url.PathEscape(p.domain)
}

func (p *Provider) recordPath(id int) string {
	return p.domainPath() + "/records/" + strconv.Itoa(id)
}

// apiError is an answer from Name.com other than 2xx.
type apiError struct {
	method, path string
	status       int
	message      string
}

func (e *apiError) Error() string {
	return fmt.Sprintf("namecom: %s %s: %d %s: %s", e.method, e.path, e.status, http.StatusText(e.status), e.message)
}

// do sends the request with the account's credentials, JSON-encoding in
// when it is not nil and decoding the answer into out when out is not nil.
func (p *Provider) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("namecom: %w", err)
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, p.url+path, body)
	if err != nil {
		return fmt.Errorf("namecom: %w", err)
	}
	req.SetBasicAuth(p.username, p.token)
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("namecom: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var answer struct {
			Message string `json:"message"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, errorBodyLimit)).Decode(&answer)
		message := strings.ReplaceAll(answer.Message, p.token, "<token>")
		return &apiError{method: method, path: path, status: resp.StatusCode, message: message}
	}
	if out == nil {
		return nil
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return fmt.Errorf("namecom: %s %s: %w", method, path, err)
	}
	return nil
}
