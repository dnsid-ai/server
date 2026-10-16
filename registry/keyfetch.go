package registry

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// ErrOperationalKeyUnreachable is matched when a self-managed agent's
// operational key cannot be read from the agent's own host. That covers no
// connection, a certificate that does not verify for the agent's name, a
// status other than 200, or a document that is not a JWKS.
var ErrOperationalKeyUnreachable = errors.New("operational key unreachable")

// ErrOperationalKeyMismatch is matched when the JWKS a self-managed agent
// hosts does not hold the key it registered.
var ErrOperationalKeyMismatch = errors.New("operational key mismatch")

// KeyFetcher reads a self-managed agent's operational key set from the
// agent's own host. The Registry consumes it when such an agent answers
// its challenge, so that only an agent that controls the name it claims,
// and serves the key it registered there, is activated. HTTPSKeyFetcher
// is the working default; a verifier running as a separate process
// implements it the same way.
type KeyFetcher interface {
	// FetchOperationalKey returns the JWKS document served at
	// https://<fqdn><OperationalKeyPath>. Whatever stops it being read
	// matches ErrOperationalKeyUnreachable.
	FetchOperationalKey(ctx context.Context, fqdn string) ([]byte, error)
}

// DefaultFetchTimeout bounds one fetch of an agent's key when the
// HTTPSKeyFetcher sets no Timeout.
const DefaultFetchTimeout = 10 * time.Second

// maxKeySetBytes is the most of a JWKS the fetcher reads. An operational
// key set is a few hundred bytes.
const maxKeySetBytes = 64 << 10

// HTTPSKeyFetcher is the KeyFetcher that fetches in this process over
// HTTPS, verifying the host's certificate for the agent's name against
// RootCAs. Only https is ever used, redirects are not followed, and the
// zero value works with the system roots.
type HTTPSKeyFetcher struct {
	// RootCAs are the certificate authorities trusted for agents' hosts.
	// Nil means the system roots. An operator with agents under a private
	// CA adds it here.
	RootCAs *x509.CertPool
	// Resolve maps a name, and every name below it, to the host:port the
	// fetch dials instead of resolving the name; the TLS handshake still
	// expects a certificate for the agent's name. It exists for a test
	// that hosts an agent on a loopback port under a name nothing
	// resolves, which is how the conformance runner works; a deployment
	// leaves it empty.
	Resolve map[string]string
	// Timeout bounds one fetch. Zero means DefaultFetchTimeout.
	Timeout time.Duration

	once   sync.Once
	client *http.Client
}

var _ KeyFetcher = (*HTTPSKeyFetcher)(nil)

// FetchOperationalKey implements KeyFetcher.
func (f *HTTPSKeyFetcher) FetchOperationalKey(ctx context.Context, fqdn string) ([]byte, error) {
	rawURL := "https://" + fqdn + OperationalKeyPath
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("registry: %w: %w", ErrOperationalKeyUnreachable, err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := f.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("registry: %w: GET %s: %w", ErrOperationalKeyUnreachable, rawURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("registry: %w: GET %s answered %s", ErrOperationalKeyUnreachable, rawURL, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxKeySetBytes+1))
	if err != nil {
		return nil, fmt.Errorf("registry: %w: reading GET %s: %w", ErrOperationalKeyUnreachable, rawURL, err)
	}
	if len(body) > maxKeySetBytes {
		return nil, fmt.Errorf("registry: %w: GET %s is larger than %d bytes", ErrOperationalKeyUnreachable, rawURL, maxKeySetBytes)
	}
	return body, nil
}

// httpClient builds the client on first use: TLS 1.2 or better against
// RootCAs, the dial override from Resolve, no redirects, no proxy from the
// environment, so a fetch goes to the agent's host and nowhere else.
func (f *HTTPSKeyFetcher) httpClient() *http.Client {
	f.once.Do(func() {
		timeout := f.Timeout
		if timeout <= 0 {
			timeout = DefaultFetchTimeout
		}
		dialer := &net.Dialer{Timeout: timeout}
		f.client = &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				TLSClientConfig:       &tls.Config{RootCAs: f.RootCAs, MinVersion: tls.VersionTLS12},
				DialContext:           f.dial(dialer),
				TLSHandshakeTimeout:   timeout,
				ResponseHeaderTimeout: timeout,
				MaxIdleConns:          1,
				IdleConnTimeout:       time.Second,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	})
	return f.client
}

// dial returns the DialContext that honours Resolve: the address of a
// name it covers is replaced by the configured one, with the TLS layer
// none the wiser.
func (f *HTTPSKeyFetcher) dial(dialer *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if target := f.resolve(addr); target != "" {
			addr = target
		}
		return dialer.DialContext(ctx, network, addr)
	}
}

// resolve returns the configured address for addr's host, or empty when
// Resolve has no entry at or above it.
func (f *HTTPSKeyFetcher) resolve(addr string) string {
	if len(f.Resolve) == 0 {
		return ""
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	for name, target := range f.Resolve {
		name = strings.TrimSuffix(strings.ToLower(name), ".")
		if host == name || strings.HasSuffix(host, "."+name) {
			return target
		}
	}
	return ""
}

// keyFetcher is the Registry's fetcher: KeyFetcher, or an HTTPSKeyFetcher
// on the system roots.
func (r *Registry) keyFetcher() KeyFetcher {
	if r.KeyFetcher == nil {
		r.KeyFetcher = &HTTPSKeyFetcher{}
	}
	return r.KeyFetcher
}

// verifyHostedKey fetches the JWKS a self-managed agent serves on its own
// name and checks it holds the key the agent registered, compared by RFC
// 7638 thumbprint. It is the proof that the agent controls the name it
// claims and serves the key it answers challenges with there.
func (r *Registry) verifyHostedKey(ctx context.Context, agent *Agent) error {
	want, err := Thumbprint(agent.OperationalKey.JWK)
	if err != nil {
		return err
	}
	raw, err := r.keyFetcher().FetchOperationalKey(ctx, agent.FQDN)
	if err != nil {
		if !errors.Is(err, ErrOperationalKeyUnreachable) {
			err = fmt.Errorf("registry: %w: %w", ErrOperationalKeyUnreachable, err)
		}
		return err
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(raw, &set); err != nil {
		return fmt.Errorf("registry: %w: the document on %s is not a JWKS: %w", ErrOperationalKeyUnreachable, agent.FQDN, err)
	}
	for _, key := range set.Keys {
		if got, err := Thumbprint(key); err == nil && got == want {
			return nil
		}
	}
	return fmt.Errorf("registry: %w: the JWKS on %s does not hold the key the agent registered (%d keys served)", ErrOperationalKeyMismatch, agent.FQDN, len(set.Keys))
}
