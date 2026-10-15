package conformance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Target is the registry under test and the client the steps reach it
// with. Every field is set from the runner's flags; nothing in it is
// specific to one operator.
type Target struct {
	// BaseURL is the reference API's origin, such as http://localhost:8080.
	// Empty when the runner has only an agent name and a resolver.
	BaseURL string
	// LogURL is the prefix of the registry's tiled log, such as
	// http://localhost:8080/log, with no trailing slash. The spec suite's
	// log scenarios read checkpoint, tiles and policy under it. The runner
	// takes it from --log-url until it can read the lr tag of the agent's
	// record; empty means the log scenarios report a precondition.
	LogURL string
	// APIKey is the key Do sends as a bearer token on every request that
	// carries no Authorization header of its own. The auth suite needs an
	// admin key here; empty means requests go out with no credentials.
	APIKey string
	// AgentFQDN is the name of an agent the registry has published, the
	// one the spec suite reads the record of. From --agent-fqdn, or
	// handed over by the runner after the core suite's agent code
	// registered one; empty means the spec scenarios that need it report
	// a precondition.
	AgentFQDN string
	// Resolver is the host:port of the nameserver AgentRecord resolves
	// through, such as the local nameserver of dnsid-server --dns-listen.
	// Empty means the system resolver.
	Resolver string
	// HTTPClient makes every request. Nil means a client with a short
	// timeout.
	HTTPClient *http.Client

	// record is the TXT record AgentRecord resolved, kept for the run.
	// Scenarios run one after another, so it needs no lock.
	record string
	// SelfManaged is what the self-managed suite plays its agents with:
	// the domain they register below and the HTTPS host they serve their
	// operational key on. Its zero value makes the scenarios that host
	// report a precondition.
	SelfManaged SelfManagedHost
}

// WithAPIKey returns a copy of the target whose requests carry key, or no
// credentials when key is empty. A scenario uses it to act as a key it
// created, or as nobody. The copy shares nothing with the original, so a
// record the original resolved is resolved again.
func (t *Target) WithAPIKey(key string) *Target {
	return &Target{
		BaseURL:    t.BaseURL,
		LogURL:     t.LogURL,
		APIKey:     key,
		AgentFQDN:  t.AgentFQDN,
		Resolver:   t.Resolver,
		HTTPClient: t.HTTPClient,
	}
}

// CodeMissingAgentFQDN is the precondition code for a scenario that needs
// a published agent's name when the runner has none: --agent-fqdn was not
// given and no core scenario handed one over.
const CodeMissingAgentFQDN = "missing_agent_fqdn"

// LookupTXT resolves the TXT records at name through Resolver, or the
// system resolver when it is empty, and returns one string per record,
// its character-strings joined with nothing between them, which is how a
// DNSid record longer than 255 bytes is carried. A resolver that cannot
// be reached is the target_unreachable precondition; a name that does not
// exist is an ordinary error, since the registry published nothing there.
func (t *Target) LookupTXT(ctx context.Context, name string) ([]string, error) {
	resolver := net.DefaultResolver
	if t.Resolver != "" {
		resolver = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				// The Go resolver asks over UDP first and retries over
				// TCP when the answer was truncated; both go to Resolver.
				d := net.Dialer{Timeout: DefaultTimeout}
				return d.DialContext(ctx, network, t.Resolver)
			},
		}
	}
	ctx, cancel := context.WithTimeout(ctx, DefaultTimeout)
	defer cancel()
	// The trailing dot keeps the stub resolver from trying search
	// domains.
	values, err := resolver.LookupTXT(ctx, strings.TrimSuffix(name, ".")+".")
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && !dnsErr.IsNotFound {
			return nil, Preconditionf(CodeTargetUnreachable, "resolving %s: %v", name, err)
		}
		return nil, fmt.Errorf("resolving %s: %w", name, err)
	}
	return values, nil
}

// AgentRecord resolves the _dnsid TXT record of AgentFQDN and returns it
// as one string, requiring exactly one record at the name as the draft
// does. The first successful lookup is kept for the rest of the run, so
// the spec scenarios read one record between them. With no AgentFQDN it
// is the missing_agent_fqdn precondition.
func (t *Target) AgentRecord(ctx context.Context) (string, error) {
	if t.AgentFQDN == "" {
		return "", Preconditionf(CodeMissingAgentFQDN, "the scenario needs --agent-fqdn, or a core scenario that registers an agent and hands its name over")
	}
	if t.record != "" {
		return t.record, nil
	}
	name := "_dnsid." + strings.TrimSuffix(strings.ToLower(t.AgentFQDN), ".")
	values, err := t.LookupTXT(ctx, name)
	if err != nil {
		return "", err
	}
	switch len(values) {
	case 0:
		return "", fmt.Errorf("no TXT record at %s", name)
	case 1:
	default:
		return "", fmt.Errorf("%d TXT records at %s, want exactly one", len(values), name)
	}
	t.record = values[0]
	return t.record, nil
}

// DefaultTimeout bounds one request, and one resolver exchange, when
// HTTPClient is nil. A registry that takes longer than this to answer a
// health check is as good as unreachable. A caller that supplies its own
// HTTPClient, such as one trusting a private CA, gives it the same bound
// for the same reason.
const DefaultTimeout = 10 * time.Second

func (t *Target) client() *http.Client {
	if t.HTTPClient != nil {
		return t.HTTPClient
	}
	return &http.Client{Timeout: DefaultTimeout}
}

// Do sends req and returns the response, adding the target's API key as
// a bearer token when the request has no Authorization header. A
// transport failure becomes a PreconditionError with CodeTargetUnreachable
// so a scenario that cannot reach the target is reported, not failed. The
// caller closes the body.
func (t *Target) Do(req *http.Request) (*http.Response, error) {
	if t.APIKey != "" && req.Header.Get("Authorization") == "" {
		req.Header.Set("Authorization", "Bearer "+t.APIKey)
	}
	resp, err := t.client().Do(req)
	if err != nil {
		if isUnreachable(err) {
			return nil, Preconditionf(CodeTargetUnreachable, "%v", err)
		}
		return nil, err
	}
	return resp, nil
}

// maxBody caps how much of a response a scenario reads. Nothing a registry
// serves is larger; a body that is gets truncated and fails to parse.
const maxBody = 1 << 20

// Response is what GetURL returns: the status, the headers and the whole
// body, read in full so the connection is reusable.
type Response struct {
	Status int
	Header http.Header
	Body   []byte
}

// Get fetches path under BaseURL and returns the status and the whole
// body.
func (t *Target) Get(ctx context.Context, path string) (int, []byte, error) {
	if t.BaseURL == "" {
		return 0, nil, Preconditionf(CodeMissingBaseURL, "the scenario needs --base-url")
	}
	resp, err := t.GetURL(ctx, strings.TrimRight(t.BaseURL, "/")+"/"+strings.TrimLeft(path, "/"))
	if err != nil {
		return 0, nil, err
	}
	return resp.Status, resp.Body, nil
}

// GetURL fetches an absolute URL, one the target handed out such as a
// jwks_uri or a resource under the log prefix, and returns the whole
// response. A transport failure is the target_unreachable precondition, as
// with Do; any status the target answered with is returned for the caller
// to judge.
func (t *Target) GetURL(ctx context.Context, rawURL string) (*Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("building GET %s: %w", rawURL, err)
	}
	return t.get(req)
}

// GetHosted fetches path from the target on behalf of host: the request
// is dialled to BaseURL like every other, but carries host in its Host
// header, which is what an ingress in front of the registry sends when a
// relying party asks for a document on an agent's own name. The runner
// cannot resolve that name, so this is how the documents a registry hosts
// there, such as the operational key JWKS, are read. The scheme is the
// base URL's whatever the document's URL says, since the registry under
// test might sit behind something that terminates TLS for it.
func (t *Target) GetHosted(ctx context.Context, host, path string) (*Response, error) {
	if t.BaseURL == "" {
		return nil, Preconditionf(CodeMissingBaseURL, "the scenario needs --base-url")
	}
	rawURL := strings.TrimRight(t.BaseURL, "/") + "/" + strings.TrimLeft(path, "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("building GET %s for host %s: %w", rawURL, host, err)
	}
	req.Host = host
	return t.get(req)
}

// GetPublished fetches a URL a registry published, such as the ek, ku or
// su URL of a record, the way the runner can reach it: when BaseURL is
// set the request is dialled there with the URL's host as Host, as
// GetHosted does, since the runner might not be able to resolve the name or
// speak TLS to it; with no BaseURL the URL is fetched as it is, which a
// deployed registry with real DNS and TLS allows. The scheme must be
// http or https.
func (t *Target) GetPublished(ctx context.Context, rawURL string) (*Response, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("%q is not a URL: %w", rawURL, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("%q is not an absolute http or https URL", rawURL)
	}
	if t.BaseURL == "" {
		return t.GetURL(ctx, rawURL)
	}
	return t.GetHosted(ctx, u.Host, u.RequestURI())
}

// get sends a GET and reads the whole body.
func (t *Target) get(req *http.Request) (*Response, error) {
	resp, err := t.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return nil, fmt.Errorf("reading GET %s body: %w", req.URL, err)
	}
	return &Response{Status: resp.StatusCode, Header: resp.Header, Body: body}, nil
}

// GetJSON fetches path, asserts the status is wantStatus and decodes the
// body into v. A body that is not JSON is an assertion failure: every
// document this runner reads is JSON.
func (t *Target) GetJSON(ctx context.Context, path string, wantStatus int, v any) error {
	status, body, err := t.Get(ctx, path)
	if err != nil {
		return err
	}
	if status != wantStatus {
		return fmt.Errorf("GET %s returned %d, want %d", path, status, wantStatus)
	}
	if err := json.Unmarshal(body, v); err != nil {
		return fmt.Errorf("GET %s body is not the expected JSON: %w", path, err)
	}
	return nil
}

// isUnreachable reports whether err says the target could not be reached
// at all: the name did not resolve, nothing accepted the connection, or
// the target did not answer in time. Anything the target did answer with,
// however malformed, is the target's behaviour and so a FAIL.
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
