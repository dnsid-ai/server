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

// Package conformancetest holds what the runner's tests share.
package conformancetest

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// Front serves a stub registry behind TLS on port 443 of every host, as
// Caddy fronts the server, and records the Host of each request it serves.
type Front struct {
	// Client sends every connection to port 443 to the front and skips
	// the certificate check, since httptest's certificate names no
	// record host; a test checks where a request went, not whom it reached.
	Client *http.Client

	mu    sync.Mutex
	hosts []string
}

// NewFront starts a front for the stub at base, closed when the test ends.
func NewFront(t testing.TB, base string) *Front {
	t.Helper()
	target, err := url.Parse(base)
	require.NoError(t, err)
	f := &Front{}
	proxy := httputil.NewSingleHostReverseProxy(target)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.hosts = append(f.hosts, r.Host)
		f.mu.Unlock()
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	dialer := &net.Dialer{}
	f.Client = &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if _, port, _ := net.SplitHostPort(addr); port == "443" {
				addr = srv.Listener.Addr().String()
			}
			return dialer.DialContext(ctx, network, addr)
		},
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // see Client
	}}
	return f
}

// Hosts returns the Host of every request the front has served, in order.
func (f *Front) Hosts() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.hosts...)
}
