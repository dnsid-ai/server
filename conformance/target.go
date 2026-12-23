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

package conformance

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
)

// Target is the registry under test and the client the steps reach it
// with. Every field is set from the runner's flags; nothing in it is
// specific to one operator.
type Target struct {
	// BaseURL is the reference API's origin, such as http://localhost:8080.
	// Empty means the runner has no API to reach: only the spec suite can
	// run, through Resolver.
	BaseURL string
	// Token is the registry's credential, from --token, which Transport
	// sends as Authorization: Bearer on every request to BaseURL's origin
	// and to no other host. Empty sends none.
	Token string
	// AdminToken is the registry's admin token, from --admin-token, which
	// only a scenario that needs admin sends in place of Token.
	AdminToken string
	// Zone is a zone the registry holds, from --zone, under which the
	// runner registers its agents at random names.
	Zone string
	// ApexZone is a zone the registry holds whose own name the apex
	// scenario registers, from --apex-zone. Empty skips it, since the
	// runner cannot name a zone it was not told.
	ApexZone string
	// HTTPClient makes every request. Nil means a client with a short
	// timeout sending through Transport.
	HTTPClient *http.Client
	// Resolver is the nameserver the runner resolves names through, as
	// host:port. Empty omits the spec suite, skips SDK-managed rotation,
	// and sends published-document requests to BaseURL.
	Resolver string
	// Record is the agent's _dnsid record as the runner resolved it
	// before the run, which the spec suite's Background picks up; see
	// ResolveRecord. Nil means no agent was named.
	Record *AgentRecord
	// direct is set on the copy a spec scenario runs with, so that with a
	// Resolver its published URLs are fetched where they point even when
	// BaseURL is set.
	direct bool
}

// forSuite is the Target a scenario of the suite at path runs with: a
// copy that fetches published URLs directly for the spec suite, t itself
// for every other suite.
func (t *Target) forSuite(path string) *Target {
	if !strings.HasPrefix(path, SuiteSpec.Path()+"/") {
		return t
	}
	c := *t
	c.direct = true
	return &c
}

// fetchesDirect reports whether a published URL is fetched where it
// points, its host resolved through Resolver, rather than through BaseURL
// with the URL's host in the Host header.
func (t *Target) fetchesDirect() bool {
	return t.Resolver != "" && (t.BaseURL == "" || t.direct)
}

// targetKey is the context key the Target travels under.
type targetKey struct{}

// WithTarget returns a context carrying t for TargetFrom. The runner
// passes it to godog as the DefaultContext, so every step receives it.
func WithTarget(ctx context.Context, t *Target) context.Context {
	return context.WithValue(ctx, targetKey{}, t)
}

// TargetFrom returns the Target in the context, or an empty one, whose
// requests fail saying --base-url is missing.
func TargetFrom(ctx context.Context) *Target {
	if t, ok := ctx.Value(targetKey{}).(*Target); ok {
		return t
	}
	return &Target{}
}

// defaultTimeout bounds one request. A registry that takes longer than this
// to answer a health check is as good as unreachable.
const defaultTimeout = 10 * time.Second

func (t *Target) client() *http.Client {
	if t.HTTPClient != nil {
		return t.HTTPClient
	}
	return &http.Client{Timeout: defaultTimeout, Transport: t.Transport()}
}

// transports keeps one transport per resolver address and roots file, so
// that the connections it pools outlive a Target the way
// http.DefaultTransport's do.
var transports = struct {
	sync.Mutex
	byKey map[transportKey]http.RoundTripper
}{byKey: map[transportKey]http.RoundTripper{}}

// transportKey names a transport by what it differs in.
type transportKey struct{ resolver, rootsFile string }

// Transport is what the default client sends through: http.DefaultTransport,
// or with a Resolver a transport that resolves every host through it, as
// a relying party reaches a deployment with TLS at its ingress. It adds
// Token to every request to BaseURL's origin. A caller that wraps the
// client's transport, as the TUI's recorder does, wraps this one so the
// resolver and the token still apply.
func (t *Target) Transport() http.RoundTripper {
	next := t.dialTransport()
	base, err := url.Parse(t.BaseURL)
	if t.BaseURL == "" || err != nil {
		return next
	}
	return &bearer{scheme: base.Scheme, host: base.Host, token: t.Token, next: next}
}

// dialTransport is Transport without the token. It trusts the system's
// roots and those in the file SSL_CERT_FILE names, which Go itself reads
// only on Linux and the BSDs, so a local CA's root works on macOS too.
func (t *Target) dialTransport() http.RoundTripper {
	file := os.Getenv("SSL_CERT_FILE")
	if t.Resolver == "" && file == "" {
		return http.DefaultTransport
	}
	transports.Lock()
	defer transports.Unlock()
	key := transportKey{resolver: t.Resolver, rootsFile: file}
	if tr, ok := transports.byKey[key]; ok {
		return tr
	}
	roots, err := rootsWith(file)
	if err != nil {
		return failingTransport{err}
	}
	tr := &http.Transport{}
	if def, ok := http.DefaultTransport.(*http.Transport); ok {
		tr = def.Clone()
	}
	tr.TLSClientConfig = &tls.Config{RootCAs: roots}
	if t.Resolver != "" {
		// 30 s is the dial timeout of http.DefaultTransport, which this replaces.
		dialer := &net.Dialer{Timeout: 30 * time.Second, Resolver: t.NetResolver()}
		tr.DialContext = dialer.DialContext
		tr.Proxy = nil // a proxy would resolve the host itself, not through the resolver
	}
	transports.byKey[key] = tr
	return tr
}

// rootsWith is the system's roots plus the certificates in file, or nil,
// the system's roots alone, when file is empty.
func rootsWith(file string) (*x509.CertPool, error) {
	if file == "" {
		return nil, nil
	}
	pem, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("SSL_CERT_FILE: %w", err)
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		roots = x509.NewCertPool()
	}
	if !roots.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("SSL_CERT_FILE: %s holds no PEM certificate", file)
	}
	return roots, nil
}

// failingTransport answers every request with err, so a bad SSL_CERT_FILE
// fails each fetch naming the file rather than being ignored.
type failingTransport struct{ err error }

func (f failingTransport) RoundTrip(*http.Request) (*http.Response, error) { return nil, f.err }

// authorizationKey is the context key of a request's Authorization
// header in place of Token; see withAuthorization.
type authorizationKey struct{}

// withAuthorization returns a context whose requests to BaseURL's origin
// carry value as their Authorization header in place of Token, or none
// when value is empty.
func withAuthorization(ctx context.Context, value string) context.Context {
	return context.WithValue(ctx, authorizationKey{}, value)
}

// bearer sets the Authorization header on every request to one origin:
// "Bearer " and token, or what the request's context names instead.
type bearer struct {
	scheme, host, token string
	next                http.RoundTripper
}

func (b *bearer) RoundTrip(req *http.Request) (*http.Response, error) {
	value, override := req.Context().Value(authorizationKey{}).(string)
	if !override {
		if b.token == "" {
			return b.next.RoundTrip(req)
		}
		value = "Bearer " + b.token
	}
	if req.URL.Scheme != b.scheme || req.URL.Host != b.host {
		return b.next.RoundTrip(req)
	}
	r := req.Clone(req.Context())
	if value == "" {
		r.Header.Del("Authorization")
	} else {
		r.Header.Set("Authorization", value)
	}
	return b.next.RoundTrip(r)
}

// NetResolver is the net.Resolver every lookup goes through, nil without
// a Resolver. It sends every query to Resolver on the network Go's
// resolver asks for, UDP first and then TCP when an answer came back
// truncated, which a _dnsid record with its authority section can.
func (t *Target) NetResolver() *net.Resolver {
	addr := t.Resolver
	if addr == "" {
		return nil
	}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, addr)
		},
	}
}

// AgentRecord is an agent's _dnsid record as the runner resolved it
// before the run: the agent's name normalised, every TXT value at
// _dnsid.<agent>, each its character-strings joined, or the error that
// stopped the lookup. The
// error is kept rather than returned so that the spec suite's Background
// reports it as each scenario's failure, which tells a registry that
// published nothing from a run that could not start.
type AgentRecord struct {
	Agent  string
	Values []string
	Err    error
}

// recordRetry is how often ResolveRecord asks again for a record that
// is not there yet.
const recordRetry = 250 * time.Millisecond

// ResolveRecord resolves _dnsid.<agent> through Resolver and returns the
// TXT values there. A name with no record is asked again until ctx ends,
// since a nameserver loads a newly written zone with a delay, so the
// caller bounds the wait with the context. A lookup the resolver did not
// answer is target_unreachable.
func (t *Target) ResolveRecord(ctx context.Context, agent string) *AgentRecord {
	rec := &AgentRecord{Agent: strings.TrimSuffix(agent, ".")}
	if name, err := dnsid.NormalizeFQDN(agent); err == nil {
		rec.Agent = name
	}
	if t.Resolver == "" {
		rec.Err = errors.New("the spec suite needs --resolver")
		return rec
	}
	// Absolute, so the resolver's search list never applies.
	name := "_dnsid." + rec.Agent + "."
	r := t.NetResolver()
	for {
		values, err := r.LookupTXT(ctx, name)
		if err == nil {
			rec.Values, rec.Err = values, nil
			return rec
		}
		var dnsErr *net.DNSError
		if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
			rec.Err = t.unresolved(err)
			return rec
		}
		rec.Err = fmt.Errorf("no TXT record at %s through %s", strings.TrimSuffix(name, "."), t.Resolver)
		select {
		case <-ctx.Done():
			return rec
		case <-time.After(recordRetry):
		}
	}
}

// Do sends req and returns the response. A transport failure is reported
// as target_unreachable, so a reader can tell a target that is down from
// one that is wrong. The caller closes the body.
func (t *Target) Do(req *http.Request) (*http.Response, error) {
	resp, err := t.client().Do(req)
	if err != nil {
		var dnsErr *net.DNSError
		if t.Resolver != "" && errors.As(err, &dnsErr) {
			return nil, t.unresolved(err)
		}
		if isUnreachable(err) {
			return nil, fmt.Errorf("target_unreachable: %w", err)
		}
		return nil, err
	}
	return resp, nil
}

// unresolved is the target_unreachable error for a name Resolver did not
// resolve. Go's resolver names the nameserver from the system's
// configuration in its error even when every query went to Resolver, so
// the message names Resolver and keeps the cause.
func (t *Target) unresolved(err error) error {
	var dnsErr *net.DNSError
	if !errors.As(err, &dnsErr) {
		return fmt.Errorf("target_unreachable: %w", err)
	}
	return fmt.Errorf("target_unreachable: resolving %s through %s: %s", strings.TrimSuffix(dnsErr.Name, "."), t.Resolver, dnsErr.Err)
}

// Get fetches path under BaseURL and returns the status, the response
// headers and the whole body.
func (t *Target) Get(ctx context.Context, path string) (int, http.Header, []byte, error) {
	return t.request(ctx, http.MethodGet, "", path, nil)
}

// Fetch gets a document by the URL the registry published it at and
// returns the status, the response headers and the whole body. With a
// Resolver and no BaseURL, or in a spec scenario, it dials the URL's host
// as the resolver answers it, and otherwise it sends the request to
// BaseURL with that host in the Host header.
func (t *Target) Fetch(ctx context.Context, rawURL string) (int, http.Header, []byte, error) {
	return t.sendTo(ctx, http.MethodGet, rawURL)
}

// sendTo is Fetch with any method and no body.
func (t *Target) sendTo(ctx context.Context, method, rawURL string) (int, http.Header, []byte, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return 0, nil, nil, fmt.Errorf("%q is not a URL the runner can fetch", rawURL)
	}
	if t.fetchesDirect() {
		return t.send(ctx, method, u.String(), "", nil)
	}
	return t.request(ctx, method, u.Host, u.RequestURI(), nil)
}

// FetchJSON adapts published-document reads to dnsid-go's fetcher contract.
// BaseURL routing is the same explicit development transport used by Fetch.
func (t *Target) FetchJSON(ctx context.Context, rawURL string, opts dnsid.FetchOptions) (json.RawMessage, *tls.Certificate, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return nil, nil, fmt.Errorf("%q is not an HTTPS document URL", rawURL)
	}
	host, allowed := strings.ToLower(u.Hostname()), strings.ToLower(opts.AllowedHost)
	if allowed != "" && host != allowed && (!opts.DomainBoundary || !strings.HasSuffix(host, "."+allowed)) {
		return nil, nil, fmt.Errorf("document host %q is outside %q", host, allowed)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Accept", "application/json")
	if opts.Revalidate {
		req.Header.Set("Cache-Control", "no-cache")
	}
	client := *t.client()
	client.Transport = t.RoundTripper()
	// Reject redirects instead of letting BaseURL routing change their meaning.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	fetchTarget := *t
	fetchTarget.HTTPClient = &client
	resp, err := fetchTarget.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("GET %s returned HTTP %d, want 200", rawURL, resp.StatusCode)
	}
	maximum := opts.MaxResponseBytes
	if maximum <= 0 {
		maximum = 1 << 20
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maximum+1))
	if err != nil {
		return nil, nil, err
	}
	if int64(len(raw)) > maximum {
		return nil, nil, fmt.Errorf("GET %s exceeds %d bytes", rawURL, maximum)
	}
	return raw, nil, nil
}

// Post sends body to path under BaseURL as application/json, exactly as
// given and nil as an empty body, so a step can send a body that is not
// JSON. It returns the status, the response headers and the whole
// response body, whatever the status, and a step decodes the body itself.
func (t *Target) Post(ctx context.Context, path string, body []byte) (int, http.Header, []byte, error) {
	if body == nil {
		body = []byte{}
	}
	return t.request(ctx, http.MethodPost, "", path, body)
}

// request sends one request under BaseURL, with the Host header set to
// host when it is not empty.
func (t *Target) request(ctx context.Context, method, host, path string, body []byte) (int, http.Header, []byte, error) {
	if t.BaseURL == "" {
		return 0, nil, nil, errors.New("the scenario needs --base-url")
	}
	u := strings.TrimRight(t.BaseURL, "/") + "/" + strings.TrimLeft(path, "/")
	return t.send(ctx, method, u, host, body)
}

// send sends one request to the URL u, with body as JSON when it is not
// nil and the Host header set to host when it is not empty, and returns
// the status, the response headers and the whole response body. The
// headers come back because a document's Content-Type is part of what a
// scenario checks.
func (t *Target) send(ctx context.Context, method, u, host string, body []byte) (int, http.Header, []byte, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, reader)
	if err != nil {
		return 0, nil, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if host != "" {
		req.Host = host
	}
	req.Header.Set("Accept", "application/json")
	resp, err := t.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, resp.Header, nil, fmt.Errorf("reading %s %s body: %w", method, u, err)
	}
	return resp.StatusCode, resp.Header, out, nil
}

// isUnreachable reports whether err says the target could not be reached
// at all: the name did not resolve, nothing accepted the connection, or
// the target did not answer in time. Anything the target did answer with,
// however malformed, is the target's behaviour and so a plain failure.
//
// http.Client wraps every error in a url.Error, which itself satisfies
// net.Error, so the inner error is what gets classified.
func isUnreachable(err error) bool {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// RoundTripper is the transport for a client that fetches published URLs
// itself, such as dnsid-go's log reader, and does what Fetch does: when
// Fetch fetches directly it is Transport, so the URL's host is resolved
// through the resolver and dialled; otherwise every request goes to
// BaseURL with the URL's host in the Host header. It sends through
// HTTPClient's transport when one is set, so a recorder on the client
// sees these requests too.
func (t *Target) RoundTripper() http.RoundTripper {
	next := t.Transport()
	if t.HTTPClient != nil && t.HTTPClient.Transport != nil {
		next = t.HTTPClient.Transport
	}
	if t.fetchesDirect() {
		return next
	}
	return &viaBaseURL{base: t.BaseURL, next: next}
}

// viaBaseURL sends every request to base with the request URL's host in
// the Host header, as Fetch does with a BaseURL.
type viaBaseURL struct {
	base string
	next http.RoundTripper
}

func (v *viaBaseURL) RoundTrip(req *http.Request) (*http.Response, error) {
	if v.base == "" {
		return nil, errors.New("the scenario needs --base-url")
	}
	base, err := url.Parse(v.base)
	if err != nil {
		return nil, fmt.Errorf("--base-url %q: %w", v.base, err)
	}
	r := req.Clone(req.Context())
	r.Host = req.URL.Host
	r.URL.Scheme, r.URL.Host = base.Scheme, base.Host
	r.URL.Path = strings.TrimRight(base.Path, "/") + "/" + strings.TrimLeft(req.URL.Path, "/")
	r.URL.RawPath = ""
	return v.next.RoundTrip(r)
}

// fetchFailure turns a fetch dnsid-go's log reader could not complete
// into the error a step reports: an HTTP status names the request as
// Target.Get does, and a transport failure is target_unreachable.
func (t *Target) fetchFailure(err *c2sptlog.ResourceFetchError) error {
	switch err.Kind {
	case c2sptlog.ResourceFetchHTTPStatus:
		return fmt.Errorf("GET %s returned HTTP %d, want 200", err.URL, err.HTTPStatus)
	case c2sptlog.ResourceFetchUnavailable:
		var dnsErr *net.DNSError
		if t.Resolver != "" && errors.As(err.Cause, &dnsErr) {
			return t.unresolved(err.Cause)
		}
		if isUnreachable(err.Cause) {
			return fmt.Errorf("target_unreachable: %w", err.Cause)
		}
		return err
	default:
		return err
	}
}
