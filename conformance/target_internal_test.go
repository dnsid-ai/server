package conformance

import (
	"context"
	"errors"
	"io"
	"net"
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
