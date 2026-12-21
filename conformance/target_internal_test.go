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
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/cucumber/godog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
			assert.Equalf(t, tc.want, isUnreachable(tc.err), "isUnreachable(%v)", tc.err)
		})
	}
}

func TestFetchNeedsAURL(t *testing.T) {
	target := &Target{BaseURL: "http://registry.test"}
	for _, raw := range []string{"", "/.well-known/jwks.json", "not a url", "https://"} {
		_, _, _, err := target.Fetch(context.Background(), raw)
		assert.ErrorContainsf(t, err, "not a URL", "Fetch(%q)", raw)
	}
}

// TestTokenGoesToBaseURLAlone: the token rides on every request to the
// base URL's origin, a published URL fetched through it included, can be
// replaced or left out per request, and never reaches another host.
func TestTokenGoesToBaseURLAlone(t *testing.T) {
	seen := func() (*httptest.Server, *[]string) {
		var got []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got = append(got, r.Header.Get("Authorization"))
		}))
		t.Cleanup(srv.Close)
		return srv, &got
	}
	base, atBase := seen()
	other, atOther := seen()
	target := &Target{BaseURL: base.URL, Token: "the-token"}
	ctx := context.Background()

	_, _, _, err := target.Get(ctx, "/v2/agent")
	require.NoError(t, err)
	_, _, _, err = target.Fetch(ctx, "https://agent.example.test/.well-known/jwks.json")
	require.NoError(t, err)
	_, _, _, err = target.Get(withAuthorization(ctx, ""), "/v2/agent")
	require.NoError(t, err)
	_, _, _, err = target.Get(withAuthorization(ctx, "Bearer admin"), "/v2/agent")
	require.NoError(t, err)
	assert.Equal(t, []string{"Bearer the-token", "Bearer the-token", "", "Bearer admin"}, *atBase)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, other.URL, nil)
	require.NoError(t, err)
	resp, err := (&http.Client{Transport: target.Transport()}).Do(req)
	require.NoError(t, err)
	resp.Body.Close()
	assert.Equal(t, []string{""}, *atOther)
}

func TestNotTheToken(t *testing.T) {
	assert.Equal(t, "abcd-efgh-aaaa", notTheToken("abcd-efgh-ijkl", ""))
	assert.Equal(t, "abcd-efgh-bbba", notTheToken("abcd-efgh-aaab", ""))
	assert.Equal(t, "abcd-efgh-bbbb", notTheToken("abcd-efgh-ijkl", "abcd-efgh-aaaa"), "the admin token is skipped")
}

// TestSDKRegistrySkips checks that the key-rotation scenario skips a
// target dnsid-go refuses to call, and builds a client for the others.
func TestSDKRegistrySkips(t *testing.T) {
	for name, tc := range map[string]struct {
		target Target
		skip   bool
	}{
		"loopback, no token":         {target: Target{BaseURL: "http://localhost:8080"}},
		"https with a token":         {target: Target{BaseURL: "https://registry.test", Token: "t"}},
		"https, no token":            {target: Target{BaseURL: "https://registry.test"}, skip: true},
		"http off loopback, a token": {target: Target{BaseURL: "http://registry.test", Token: "t"}, skip: true},
	} {
		t.Run(name, func(t *testing.T) {
			client, err := sdkRegistry(WithTarget(context.Background(), &tc.target))
			if tc.skip {
				assert.ErrorIs(t, err, godog.ErrSkip)
				return
			}
			require.NoError(t, err)
			assert.NotNil(t, client)
		})
	}
}

// TestSpecSuiteFetchesDirectly: with a resolver, a spec scenario fetches
// a published URL where it points, and every other suite's goes to the
// base URL with the URL's host in the Host header.
func TestSpecSuiteFetchesDirectly(t *testing.T) {
	var hosts []string
	base := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		hosts = append(hosts, r.Host)
	}))
	t.Cleanup(base.Close)
	published := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		hosts = append(hosts, "direct "+r.Host)
	}))
	t.Cleanup(published.Close)
	target := &Target{BaseURL: base.URL, Resolver: "127.0.0.1:53"}
	ctx := context.Background()
	// An IP literal is dialled without a lookup.
	rawURL := published.URL + "/.well-known/jwks.json"

	for _, path := range []string{SuiteSpec.Path() + "/ku-operational-key.feature", SuiteCore.Path() + "/agent-jwks.feature", "features/spec-like/x.feature"} {
		_, _, _, err := target.forSuite(path).Fetch(ctx, rawURL)
		require.NoError(t, err, path)
	}
	host := strings.TrimPrefix(published.URL, "http://")
	assert.Equal(t, []string{"direct " + host, host, host}, hosts)
	assert.False(t, target.direct, "the run's Target is unchanged")
}

// TestSSLCertFile: the runner trusts the certificates in the file
// SSL_CERT_FILE names on every OS, since Go itself ignores the variable on
// macOS, with and without a resolver.
func TestSSLCertFile(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)
	// Go reads SSL_CERT_FILE once, with the system's roots, before this test sets it.
	_, err := x509.SystemCertPool()
	require.NoError(t, err)
	file := filepath.Join(t.TempDir(), "root.crt")
	require.NoError(t, os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600))
	t.Setenv("SSL_CERT_FILE", file)

	for _, resolver := range []string{"", "127.0.0.1:53"} {
		target := &Target{BaseURL: srv.URL, Resolver: resolver}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
		require.NoError(t, err)
		resp, err := target.client().Do(req)
		require.NoErrorf(t, err, "resolver %q", resolver)
		_ = resp.Body.Close()
	}
}
