package conformance

import (
	"bytes"
	"context"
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
	BaseURL string
	// ApexZone is a zone the registry holds whose own name the apex
	// scenarios register, from --apex-zone. Empty skips them, since the
	// runner cannot name a zone it was not told.
	ApexZone string
	// HTTPClient makes every request. Nil means a client with a short
	// timeout.
	HTTPClient *http.Client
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
	return &http.Client{Timeout: defaultTimeout}
}

// Do sends req and returns the response. A transport failure is reported
// as target_unreachable, so a reader can tell a target that is down from
// one that is wrong. The caller closes the body.
func (t *Target) Do(req *http.Request) (*http.Response, error) {
	resp, err := t.client().Do(req)
	if err != nil {
		if isUnreachable(err) {
			return nil, fmt.Errorf("target_unreachable: %w", err)
		}
		return nil, err
	}
	return resp, nil
}

// Get fetches path under BaseURL and returns the status, the response
// headers and the whole body.
func (t *Target) Get(ctx context.Context, path string) (int, http.Header, []byte, error) {
	return t.request(ctx, http.MethodGet, "", path, nil)
}

// Fetch gets a document by the URL the registry published it at, such as
// an agent's operational key URL, and returns the status, the response
// headers and the whole body. The runner has no resolver yet, so the
// request goes to BaseURL with the URL's host in the Host header; this is
// the one place that changes when it gains one.
func (t *Target) Fetch(ctx context.Context, rawURL string) (int, http.Header, []byte, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return 0, nil, nil, fmt.Errorf("%q is not a URL the runner can fetch", rawURL)
	}
	return t.request(ctx, http.MethodGet, u.Host, u.RequestURI(), nil)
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

// request sends one request under BaseURL, with body as JSON when it is
// not nil and the Host header set to host when it is not empty, and
// returns the status, the response headers and the whole response body.
// The headers come back because a document's Content-Type is part of
// what a scenario checks.
func (t *Target) request(ctx context.Context, method, host, path string, body []byte) (int, http.Header, []byte, error) {
	if t.BaseURL == "" {
		return 0, nil, nil, errors.New("the scenario needs --base-url")
	}
	u := strings.TrimRight(t.BaseURL, "/") + "/" + strings.TrimLeft(path, "/")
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
		return resp.StatusCode, resp.Header, nil, fmt.Errorf("reading %s %s body: %w", method, path, err)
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
