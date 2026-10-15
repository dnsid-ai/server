package conformance

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"syscall"
	"testing"
)

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func TestIsUnreachable(t *testing.T) {
	wrap := func(err error) error { return &url.Error{Op: "Get", URL: "http://registry.test/health", Err: err} }
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"connection refused", wrap(&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}), true},
		{"name does not resolve", wrap(&net.DNSError{Err: "no such host", Name: "registry.test"}), true},
		{"timeout", wrap(timeoutErr{}), true},
		{"context deadline", wrap(context.DeadlineExceeded), true},
		{"reset while reading", wrap(&net.OpError{Op: "read", Err: syscall.ECONNRESET}), false},
		{"malformed response", wrap(errors.New("malformed HTTP response \"garbage\"")), false},
		{"unsupported scheme", wrap(errors.New("unsupported protocol scheme \"localhost\"")), false},
		{"too many redirects", wrap(errors.New("stopped after 10 redirects")), false},
		{"unexpected EOF", wrap(io.ErrUnexpectedEOF), false},
		{"context cancelled", wrap(context.Canceled), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isUnreachable(tc.err); got != tc.want {
				t.Fatalf("isUnreachable(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

// TestDoSendsAPIKey checks the target's key goes out as a bearer token,
// that a request's own Authorization header is left alone, and that
// WithAPIKey("") sends no credentials.
func TestDoSendsAPIKey(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("Authorization")
	}))
	defer srv.Close()
	target := &Target{BaseURL: srv.URL, APIKey: "admin-key", HTTPClient: srv.Client()}
	cases := []struct {
		name   string
		target *Target
		header string
		want   string
	}{
		{"target key", target, "", "Bearer admin-key"},
		{"own header wins", target, "Bearer other", "Bearer other"},
		{"as another key", target.WithAPIKey("member-key"), "", "Bearer member-key"},
		{"as nobody", target.WithAPIKey(""), "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/x", nil)
			if err != nil {
				t.Fatal(err)
			}
			if tc.header != "" {
				req.Header.Set("Authorization", tc.header)
			}
			resp, err := tc.target.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if got != tc.want {
				t.Fatalf("Authorization = %q, want %q", got, tc.want)
			}
		})
	}
	if target.APIKey != "admin-key" {
		t.Fatal("WithAPIKey changed the original target")
	}
}
