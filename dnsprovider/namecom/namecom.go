// Package namecom is the registry.DNSProvider that publishes _dnsid TXT
// records through the Name.com API v4, over net/http with no SDK. The
// caller supplies the API credentials, the domain registered at Name.com
// that the managed zone is, and optionally the HTTP client and base URL,
// so a test runs against an httptest fake of the endpoints.
//
// Name.com keeps one record per value, each with its own ID, so an agent's
// record is the TXT record whose host is _dnsid.<agent relative to the
// domain>. Every call lists the domain's records first to find it, which
// is how ErrAlreadyExists and ErrNotFound are told apart; publish is then
// a POST, update a PUT of the record found, remove a DELETE of it.
package namecom

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/dnsid-ai/server/registry"
)

const (
	// DefaultBaseURL is the production API when Provider.BaseURL is empty.
	// Name.com's test environment is https://api.dev.name.com/v4.
	DefaultBaseURL = "https://api.name.com/v4"
	// DefaultTTL is the TTL of a published record when Provider.TTL is
	// zero. It is the lowest Name.com accepts.
	DefaultTTL = 300 * time.Second
	// maxPerPage is the most records Name.com returns per page.
	maxPerPage = 1000
	// maxBody bounds an API response read into memory.
	maxBody = 8 << 20
)

// defaultClient is used when Provider.Client is nil. A client without a
// timeout would wait forever on a stalled API.
var defaultClient = &http.Client{Timeout: 30 * time.Second}

// Provider publishes into one domain through one set of credentials.
// Username, Token and Domain are required; the rest have defaults. A
// Provider is safe for concurrent use.
type Provider struct {
	// Client makes the requests. Nil means a client with a 30s timeout.
	Client *http.Client
	// BaseURL is the API root, DefaultBaseURL when empty.
	BaseURL string
	// Username and Token are the Name.com API credentials, sent as HTTP
	// basic authentication.
	Username string
	Token    string
	// Domain is the domain registered at Name.com that the agents' names
	// fall under, the managed zone.
	Domain string
	// TTL is the TTL of published records. Zero means DefaultTTL.
	TTL time.Duration
}

var _ registry.DNSProvider = (*Provider)(nil)

// Record is a DNS record as the Name.com API represents it.
type Record struct {
	ID         int64  `json:"id,omitempty"`
	DomainName string `json:"domainName,omitempty"`
	Host       string `json:"host"`
	FQDN       string `json:"fqdn,omitempty"`
	Type       string `json:"type"`
	Answer     string `json:"answer"`
	TTL        int64  `json:"ttl"`
}

// APIError is a response from the API with a status outside 2xx.
type APIError struct {
	Status  int
	Message string `json:"message"`
	Details string `json:"details"`
}

func (e *APIError) Error() string {
	s := fmt.Sprintf("name.com: %d %s", e.Status, http.StatusText(e.Status))
	if e.Message != "" {
		s += ": " + e.Message
	}
	if e.Details != "" {
		s += " (" + e.Details + ")"
	}
	return s
}

// PublishRecord implements registry.DNSProvider.
func (p *Provider) PublishRecord(ctx context.Context, fqdn, record string) error {
	host, err := p.host(ctx, fqdn)
	if err != nil {
		return err
	}
	existing, err := p.find(ctx, host)
	if err != nil {
		return err
	}
	if len(existing) > 0 {
		return fmt.Errorf("name.com: record for %s: %w", fqdn, registry.ErrAlreadyExists)
	}
	return p.do(ctx, http.MethodPost, p.recordsURL(0), p.record(host, record), nil)
}

// UpdateRecord implements registry.DNSProvider. Should more than one TXT
// record be at the host, the first is updated and the rest removed, so the
// agent is left with exactly one.
func (p *Provider) UpdateRecord(ctx context.Context, fqdn, record string) error {
	host, err := p.host(ctx, fqdn)
	if err != nil {
		return err
	}
	existing, err := p.find(ctx, host)
	if err != nil {
		return err
	}
	if len(existing) == 0 {
		return fmt.Errorf("name.com: record for %s: %w", fqdn, registry.ErrNotFound)
	}
	if err := p.do(ctx, http.MethodPut, p.recordsURL(existing[0].ID), p.record(host, record), nil); err != nil {
		return err
	}
	return p.remove(ctx, existing[1:])
}

// RemoveRecord implements registry.DNSProvider.
func (p *Provider) RemoveRecord(ctx context.Context, fqdn string) error {
	host, err := p.host(ctx, fqdn)
	if err != nil {
		return err
	}
	existing, err := p.find(ctx, host)
	if err != nil {
		return err
	}
	if len(existing) == 0 {
		return fmt.Errorf("name.com: record for %s: %w", fqdn, registry.ErrNotFound)
	}
	return p.remove(ctx, existing)
}

// host checks the context and the configuration and returns the agent's
// record host relative to the domain: _dnsid.<agent> for agent.<domain>,
// _dnsid for the domain itself.
func (p *Provider) host(ctx context.Context, fqdn string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if p.Username == "" || p.Token == "" {
		return "", errors.New("name.com: no credentials configured")
	}
	if p.Domain == "" {
		return "", errors.New("name.com: no domain configured")
	}
	name, domain := canonical(fqdn), canonical(p.Domain)
	switch {
	case name == domain:
		return "_dnsid", nil
	case strings.HasSuffix(name, "."+domain):
		return "_dnsid." + strings.TrimSuffix(name, "."+domain), nil
	}
	return "", fmt.Errorf("name.com: %s is not under the domain %s", fqdn, p.Domain)
}

// find lists the domain's records, every page, and returns the TXT records
// at host in the order the API listed them.
func (p *Provider) find(ctx context.Context, host string) ([]Record, error) {
	var found []Record
	for page := 1; ; {
		var out struct {
			Records  []Record `json:"records"`
			NextPage int      `json:"nextPage"`
		}
		u := p.recordsURL(0) + "?" + url.Values{
			"page":    {strconv.Itoa(page)},
			"perPage": {strconv.Itoa(maxPerPage)},
		}.Encode()
		if err := p.do(ctx, http.MethodGet, u, nil, &out); err != nil {
			return nil, err
		}
		for _, r := range out.Records {
			if strings.EqualFold(r.Type, "TXT") && strings.EqualFold(r.Host, host) {
				found = append(found, r)
			}
		}
		if out.NextPage <= page {
			return found, nil
		}
		page = out.NextPage
	}
}

func (p *Provider) remove(ctx context.Context, records []Record) error {
	for _, r := range records {
		if err := p.do(ctx, http.MethodDelete, p.recordsURL(r.ID), nil, nil); err != nil {
			return err
		}
	}
	return nil
}

func (p *Provider) record(host, answer string) *Record {
	ttl := p.TTL
	if ttl == 0 {
		ttl = DefaultTTL
	}
	return &Record{Host: host, Type: "TXT", Answer: answer, TTL: int64(ttl / time.Second)}
}

// recordsURL is the records collection of the domain, or one record of it
// when id is not zero.
func (p *Provider) recordsURL(id int64) string {
	base := p.BaseURL
	if base == "" {
		base = DefaultBaseURL
	}
	u := strings.TrimSuffix(base, "/") + "/domains/" + url.PathEscape(canonical(p.Domain)) + "/records"
	if id != 0 {
		u += "/" + strconv.FormatInt(id, 10)
	}
	return u
}

// do sends one request with the credentials, encoding in as JSON when it
// is not nil and decoding the response into out when that is not nil. A
// status outside 2xx is an *APIError.
func (p *Provider) do(ctx context.Context, method, u string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("name.com: encoding request: %w", err)
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return fmt.Errorf("name.com: %s %s: %w", method, u, err)
	}
	req.SetBasicAuth(p.Username, p.Token)
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := p.Client
	if client == nil {
		client = defaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("name.com: %s %s: %w", method, u, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return fmt.Errorf("name.com: %s %s: reading response: %w", method, u, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		apiErr := &APIError{Status: resp.StatusCode}
		_ = json.Unmarshal(data, apiErr) // a non-JSON body leaves the message empty
		return fmt.Errorf("%s %s: %w", method, u, apiErr)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("name.com: %s %s: decoding response: %w", method, u, err)
	}
	return nil
}

// canonical is the form a DNS name is compared in: lower case, no trailing
// dot.
func canonical(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}
