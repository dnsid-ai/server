package scenarios

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"

	"github.com/dnsid-ai/server/conformance"
)

// operationalKeyPath is where an agent serves its operational key JWKS on
// its own name. The draft fixes the host, not the path; this is the path
// dnsid-go's agents use and the one a registry fetches a self-managed
// agent's key from.
const operationalKeyPath = "/.well-known/jwks.json"

// Codes a registry answers a self-managed agent's challenge with when its
// hosted key cannot be used: not fetched over valid HTTPS, or not the key
// it registered.
const (
	codeOperationalKeyUnreachable = "operational_key_unreachable"
	codeOperationalKeyMismatch    = "operational_key_mismatch"
)

// selfManagedRegister registers an agent on a name of its own, the way
// dnsid-go does when the agent hosts its own documents: a domain and no
// managed field. The registry must take the name as given and report the
// agent as self-hosted, with a challenge to answer and the ku URL on the
// agent's name over HTTPS. It must refuse a self-managed registration
// without a domain, and it must not claim the name itself: a request for
// it is not answered with the agent's key. A registry with self-managed
// agents off reports the self_managed_disabled precondition at the first
// step.
func selfManagedRegister() *conformance.Scenario {
	var a *agent
	return &conformance.Scenario{
		ID:    "self-managed-register",
		Suite: conformance.SuiteSelfManaged,
		Tags:  []string{"optional-feature"},
		Steps: []conformance.Step{
			{
				Name: "register",
				Run: func(ctx context.Context, t *conformance.Target) error {
					var err error
					if a, err = newSelfManagedAgent(selfManagedDomain(t)); err != nil {
						return err
					}
					return a.register(ctx, t)
				},
			},
			{
				Name: "status-self-managed",
				Run: func(ctx context.Context, t *conformance.Target) error {
					return a.expectSelfManagedProvisioning(ctx, t)
				},
			},
			{
				Name: "domain-required",
				Run: func(ctx context.Context, t *conformance.Target) error {
					key, err := a.publicJWK()
					if err != nil {
						return err
					}
					_, err = requestJSON(ctx, t, http.MethodPost, "/api/v1/agent", map[string]any{"public_key": key, "environment": "production"}, nil)
					return expectAPIError(err, "POST /api/v1/agent without managed or domain", http.StatusBadRequest, "")
				},
			},
			{
				Name: "host-not-claimed",
				Run: func(ctx context.Context, t *conformance.Target) error {
					return a.expectHostNotClaimed(ctx, t)
				},
			},
		},
	}
}

// selfManagedVerify proves the registry verifies a self-managed agent
// against the agent's own host before activating it. The runner hosts
// the agent's operational key over HTTPS on a throwaway CA the registry
// was told to trust, registers and answers the challenge. It then checks
// the agent is ACTIVE and that the registry fetched the key with a TLS
// handshake for the agent's name. Then two agents that must not activate:
// one whose host serves a key other than the one it registered, and one
// whose host presents a certificate the CA did not sign. A registry with
// self-managed agents off reports the self_managed_disabled precondition
// at the register step; a runner without a host to serve reports
// missing_self_managed_host before that.
func selfManagedVerify() *conformance.Scenario {
	var host *selfManagedHost
	var a, mismatched, untrusted *agent
	return &conformance.Scenario{
		ID:    "self-managed-verify",
		Suite: conformance.SuiteSelfManaged,
		Tags:  []string{"optional-feature", "security"},
		Steps: []conformance.Step{
			{
				Name: "host-operational-key",
				Run: func(_ context.Context, t *conformance.Target) error {
					if !t.SelfManaged.Ready() {
						return conformance.Preconditionf(conformance.CodeMissingSelfManagedHost, "the scenario hosts an agent's key over HTTPS and needs --self-managed-ca-dir and --self-managed-listen")
					}
					domain := t.SelfManaged.Domain
					var err error
					if a, err = newSelfManagedAgent(domain); err != nil {
						return err
					}
					if mismatched, err = newSelfManagedAgent(domain); err != nil {
						return err
					}
					if untrusted, err = newSelfManagedAgent(domain); err != nil {
						return err
					}
					other := dnsid.GenerateEd25519KeyProvider()
					host, err = serveSelfManagedHost(t.SelfManaged, map[string]*dnsid.LocalKeyProvider{
						a.name:          a.keys,
						mismatched.name: other,
						untrusted.name:  untrusted.keys,
					}, untrusted.name)
					return err
				},
			},
			{
				Name: "register",
				Run: func(ctx context.Context, t *conformance.Target) error {
					if err := a.register(ctx, t); err != nil {
						return err
					}
					return a.expectSelfManagedProvisioning(ctx, t)
				},
			},
			{
				Name: "answer-challenge",
				Run: func(ctx context.Context, t *conformance.Target) error {
					return a.answerChallenge(ctx, t)
				},
			},
			{
				Name: "status-ready",
				Run: func(ctx context.Context, t *conformance.Target) error {
					return a.expectReady(ctx, t)
				},
			},
			{
				Name: "key-fetched",
				Run: func(context.Context, *conformance.Target) error {
					fetches := host.fetches(a.name)
					if len(fetches) == 0 {
						return fmt.Errorf("the registry activated %s without fetching %s from its host", a.name, operationalKeyPath)
					}
					for _, f := range fetches {
						if !strings.EqualFold(f.serverName, a.name) {
							return fmt.Errorf("the registry fetched the key with a TLS handshake for %q, want the agent's name %s", f.serverName, a.name)
						}
					}
					return nil
				},
			},
			{
				Name: "key-mismatch-refused",
				Run: func(ctx context.Context, t *conformance.Target) error {
					return mismatched.expectChallengeRefused(ctx, t, codeOperationalKeyMismatch, "a host serving a key other than the one registered")
				},
			},
			{
				Name: "untrusted-host-refused",
				Run: func(ctx context.Context, t *conformance.Target) error {
					return untrusted.expectChallengeRefused(ctx, t, codeOperationalKeyUnreachable, "a host whose certificate the trusted CA did not sign")
				},
			},
			{
				Name: "host-not-claimed",
				Run: func(ctx context.Context, t *conformance.Target) error {
					return a.expectHostNotClaimed(ctx, t)
				},
			},
		},
		Cleanup: func(context.Context, *conformance.Target) error {
			if host != nil {
				host.close()
			}
			return nil
		},
	}
}

// selfManagedDomain is the domain the runner's self-managed agents
// register below: the configured one, or a name under the reserved test
// TLD for a scenario that only registers and never hosts.
func selfManagedDomain(t *conformance.Target) string {
	if t.SelfManaged.Domain != "" {
		return t.SelfManaged.Domain
	}
	return "self-managed.example.test"
}

// expectSelfManagedProvisioning is expectProvisioning plus what a
// self-managed agent's status must say: managed self, and the ku URL on
// the agent's own name over HTTPS, since the registry fetches it.
func (a *agent) expectSelfManagedProvisioning(ctx context.Context, t *conformance.Target) error {
	detail, err := a.expectProvisioning(ctx, t)
	if err != nil {
		return err
	}
	ku, err := parseKuURL(detail.PublicationConfig.KuURL, a.domain)
	if err != nil {
		return fmt.Errorf("GET %s: publication_config.ku_url: %w", a.statusPath(), err)
	}
	if ku.Scheme != "https" {
		return fmt.Errorf("GET %s: publication_config.ku_url = %q, want https: the agent hosts its key and the registry must fetch it over TLS", a.statusPath(), ku)
	}
	if ku.Path != operationalKeyPath {
		return fmt.Errorf("GET %s: publication_config.ku_url = %q, want the path %s the agent serves", a.statusPath(), ku, operationalKeyPath)
	}
	return nil
}

// expectChallengeRefused registers the agent, answers its challenge
// correctly and requires the registry to refuse with 400 and the given
// code, leaving the agent in PROVISIONING: the answer was right, the
// hosted key was not.
func (a *agent) expectChallengeRefused(ctx context.Context, t *conformance.Target, code, why string) error {
	if err := a.register(ctx, t); err != nil {
		return err
	}
	detail, err := a.expectProvisioning(ctx, t)
	if err != nil {
		return err
	}
	signature, err := a.sign(detail.Challenge)
	if err != nil {
		return err
	}
	_, err = a.submitChallenge(ctx, t, detail.Challenge, signature)
	if err := expectAPIError(err, "POST "+a.challengePath()+" for "+why, http.StatusBadRequest, code); err != nil {
		return err
	}
	if _, err := a.expectProvisioning(ctx, t); err != nil {
		return fmt.Errorf("after the refusal: %w", err)
	}
	return nil
}

// expectHostNotClaimed asks the registry for the operational key path
// with the agent's own name as Host, the way an ingress does, and
// requires that it does not answer with the agent's key. A self-managed
// agent hosts that itself, and a registry that serves it is claiming a
// name it does not control.
func (a *agent) expectHostNotClaimed(ctx context.Context, t *conformance.Target) error {
	resp, err := t.GetHosted(ctx, a.domain, operationalKeyPath)
	if err != nil {
		return err
	}
	if resp.Status != http.StatusOK {
		return nil
	}
	set, err := dnsid.ParseJWKS(resp.Body)
	if err != nil {
		return nil
	}
	registered := a.keys.JWK()
	if registered == nil {
		return errors.New("the key provider has no active key")
	}
	sum, err := registered.Thumbprint(crypto.SHA256)
	if err != nil {
		return fmt.Errorf("computing the registered key's thumbprint: %w", err)
	}
	want := base64.RawURLEncoding.EncodeToString(sum)
	for _, key := range set.SigningKeys() {
		if got, err := key.Thumbprint(); err == nil && got == want {
			return fmt.Errorf("GET %s on host %s answered 200 with the agent's key: the registry claims a self-managed agent's name", operationalKeyPath, a.domain)
		}
	}
	return nil
}

// selfManagedHost is the runner serving agents' operational keys over
// HTTPS on their own names, one JWKS per name, on the listener and CA the
// target was given. It records every fetch so a scenario can prove the
// registry made one.
type selfManagedHost struct {
	server *httptest.Server
	mu     sync.Mutex
	seen   map[string][]keyFetch
}

// keyFetch is one request for a hosted key: who the TLS handshake was for
// and the Host header sent.
type keyFetch struct {
	serverName string
	host       string
}

// serveSelfManagedHost starts the host. Every name in keys gets a JWKS of
// that provider's active key on a certificate the CA signed; untrustedName
// is served on a self-signed certificate instead, so a registry that
// checks TLS cannot fetch it.
func serveSelfManagedHost(cfg conformance.SelfManagedHost, keys map[string]*dnsid.LocalKeyProvider, untrustedName string) (*selfManagedHost, error) {
	var names []string
	for name := range keys {
		if name != untrustedName {
			names = append(names, name)
		}
	}
	trusted, err := hostCertificate(&cfg.CA, names)
	if err != nil {
		return nil, err
	}
	selfSigned, err := hostCertificate(nil, []string{untrustedName})
	if err != nil {
		return nil, err
	}
	h := &selfManagedHost{seen: map[string][]keyFetch{}}
	h.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.ToLower(strings.TrimSuffix(r.Host, "."))
		if hn, _, err := net.SplitHostPort(name); err == nil {
			name = hn
		}
		serverName := ""
		if r.TLS != nil {
			serverName = r.TLS.ServerName
		}
		h.mu.Lock()
		h.seen[name] = append(h.seen[name], keyFetch{serverName: serverName, host: r.Host})
		h.mu.Unlock()
		provider := keys[name]
		if r.URL.Path != operationalKeyPath || provider == nil || provider.JWK() == nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{provider.JWK()}})
	}))
	// NewUnstartedServer listens on a port of its own; the registry under
	// test was told about the target's, so serve on that instead.
	_ = h.server.Listener.Close()
	h.server.Listener = cfg.Listener
	h.server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if strings.EqualFold(strings.TrimSuffix(hello.ServerName, "."), untrustedName) {
				return &selfSigned, nil
			}
			return &trusted, nil
		},
	}
	// The untrusted name's handshakes fail on purpose; keep the server
	// from logging each one.
	h.server.Config.ErrorLog = log.New(io.Discard, "", 0)
	h.server.StartTLS()
	return h, nil
}

// fetches returns every request the host saw for the name.
func (h *selfManagedHost) fetches(name string) []keyFetch {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]keyFetch(nil), h.seen[strings.ToLower(name)]...)
}

// close stops the host and closes its listener.
func (h *selfManagedHost) close() {
	h.server.Close()
}

// hostCertificate mints a certificate for the names, signed by the CA,
// or self-signed when ca is nil, valid for a day, with its own P-256 key.
func hostCertificate(ca *tls.Certificate, names []string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generating the host key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("choosing a serial: %w", err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "dnsid-conformance agent host"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     names,
	}
	parent := template
	var signingKey any = key
	if ca != nil {
		if ca.Leaf == nil {
			leaf, err := x509.ParseCertificate(ca.Certificate[0])
			if err != nil {
				return tls.Certificate{}, fmt.Errorf("reading the CA certificate: %w", err)
			}
			ca.Leaf = leaf
		}
		parent, signingKey = ca.Leaf, ca.PrivateKey
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signingKey)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("signing the host certificate: %w", err)
	}
	chain := [][]byte{der}
	if ca != nil {
		chain = append(chain, ca.Certificate[0])
	}
	return tls.Certificate{Certificate: chain, PrivateKey: key}, nil
}
