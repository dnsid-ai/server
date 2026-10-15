package registry

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// tlsHost serves handler over HTTPS on a loopback port with a certificate
// for names, signed by a CA made for the test. It returns the server and
// a pool trusting that CA, and a fetcher resolving every name to the
// server, the way dnsid-server is configured for the conformance runner.
func tlsHost(t *testing.T, handler http.Handler, names ...string) (*httptest.Server, *HTTPSKeyFetcher) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: names[0]},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: names,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER, caDER}, PrivateKey: leafKey}}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	resolve := map[string]string{}
	for _, name := range names {
		resolve[name] = srv.Listener.Addr().String()
	}
	return srv, &HTTPSKeyFetcher{RootCAs: pool, Resolve: resolve, Timeout: 5 * time.Second}
}

// jwksOf serves the key as a one-key JWKS on the agent's path.
func jwksOf(key []byte) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+OperationalKeyPath, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"keys":[` + string(key) + `]}`))
	})
	return mux
}

func TestHTTPSKeyFetcher(t *testing.T) {
	_, key := ed25519JWK(t)
	const name = "agent.example.org"

	t.Run("fetches over trusted tls", func(t *testing.T) {
		var sni atomic.Value
		mux := http.NewServeMux()
		mux.HandleFunc("GET "+OperationalKeyPath, func(w http.ResponseWriter, r *http.Request) {
			sni.Store(r.TLS.ServerName + " " + r.Host)
			_, _ = w.Write([]byte(`{"keys":[` + string(key) + `]}`))
		})
		_, f := tlsHost(t, mux, name)
		body, err := f.FetchOperationalKey(t.Context(), name)
		if err != nil {
			t.Fatal(err)
		}
		if string(body) != `{"keys":[`+string(key)+`]}` {
			t.Fatalf("body = %s", body)
		}
		if got := sni.Load(); got != name+" "+name {
			t.Fatalf("the host saw %q, want a handshake and Host for %s", got, name)
		}
	})

	t.Run("untrusted certificate", func(t *testing.T) {
		_, f := tlsHost(t, jwksOf(key), name)
		f.RootCAs = x509.NewCertPool()
		_, err := f.FetchOperationalKey(t.Context(), name)
		if !errors.Is(err, ErrOperationalKeyUnreachable) {
			t.Fatalf("err = %v, want ErrOperationalKeyUnreachable", err)
		}
	})

	t.Run("certificate for another name", func(t *testing.T) {
		_, f := tlsHost(t, jwksOf(key), "other.example.org")
		f.Resolve[name] = f.Resolve["other.example.org"]
		_, err := f.FetchOperationalKey(t.Context(), name)
		if !errors.Is(err, ErrOperationalKeyUnreachable) {
			t.Fatalf("err = %v, want ErrOperationalKeyUnreachable", err)
		}
	})

	t.Run("not found", func(t *testing.T) {
		_, f := tlsHost(t, http.NotFoundHandler(), name)
		_, err := f.FetchOperationalKey(t.Context(), name)
		if !errors.Is(err, ErrOperationalKeyUnreachable) {
			t.Fatalf("err = %v, want ErrOperationalKeyUnreachable", err)
		}
	})

	t.Run("redirect not followed", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("GET "+OperationalKeyPath, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		})
		mux.HandleFunc("GET /elsewhere", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"keys":[` + string(key) + `]}`))
		})
		_, f := tlsHost(t, mux, name)
		_, err := f.FetchOperationalKey(t.Context(), name)
		if !errors.Is(err, ErrOperationalKeyUnreachable) {
			t.Fatalf("err = %v, want ErrOperationalKeyUnreachable", err)
		}
	})

	t.Run("nothing listening", func(t *testing.T) {
		srv, f := tlsHost(t, jwksOf(key), name)
		srv.Close()
		_, err := f.FetchOperationalKey(t.Context(), name)
		if !errors.Is(err, ErrOperationalKeyUnreachable) {
			t.Fatalf("err = %v, want ErrOperationalKeyUnreachable", err)
		}
	})

	t.Run("too large", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("GET "+OperationalKeyPath, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(make([]byte, maxKeySetBytes+1))
		})
		_, f := tlsHost(t, mux, name)
		_, err := f.FetchOperationalKey(t.Context(), name)
		if !errors.Is(err, ErrOperationalKeyUnreachable) {
			t.Fatalf("err = %v, want ErrOperationalKeyUnreachable", err)
		}
	})
}

func TestHTTPSKeyFetcherResolve(t *testing.T) {
	f := &HTTPSKeyFetcher{Resolve: map[string]string{"Self-Managed.example.test.": "127.0.0.1:20443"}}
	tests := []struct {
		addr string
		want string
	}{
		{"agent.self-managed.example.test:443", "127.0.0.1:20443"},
		{"a.b.self-managed.example.test:443", "127.0.0.1:20443"},
		{"self-managed.example.test:443", "127.0.0.1:20443"},
		{"AGENT.self-managed.example.test.:443", "127.0.0.1:20443"},
		{"notself-managed.example.test:443", ""},
		{"agent.example.test:443", ""},
		{"self-managed.example.test", "127.0.0.1:20443"},
	}
	for _, tt := range tests {
		if got := f.resolve(tt.addr); got != tt.want {
			t.Errorf("resolve(%q) = %q, want %q", tt.addr, got, tt.want)
		}
	}
	if (&HTTPSKeyFetcher{}).resolve("agent.example.test:443") != "" {
		t.Error("an empty Resolve resolved something")
	}
}

// countingFetcher wraps a fetcher and counts calls, to prove when the
// registry reaches out and when it does not.
type countingFetcher struct {
	KeyFetcher
	calls atomic.Int32
}

func (c *countingFetcher) FetchOperationalKey(ctx context.Context, fqdn string) ([]byte, error) {
	c.calls.Add(1)
	return c.KeyFetcher.FetchOperationalKey(ctx, fqdn)
}

// TestAnswerChallengeSelfManaged checks the outbound verification: a
// self-managed agent is activated only when its host serves the key it
// registered over TLS the registry trusts; the answer is checked before
// the host is contacted; a managed agent never causes a fetch.
func TestAnswerChallengeSelfManaged(t *testing.T) {
	priv, key := ed25519JWK(t)
	otherPriv, otherKey := ed25519JWK(t)
	const name = "agent.example.org"

	tests := []struct {
		name      string
		hosted    []byte // key the host serves; nil serves 404
		untrusted bool   // the host's CA is not trusted
		nonce     func(*Challenge) string
		sig       func(*Challenge) []byte
		before    func(t *testing.T, r *Registry, c *Challenge)
		wantErr   error
		wantCalls int32
	}{
		{"hosted key matches", key, false, nil, nil, nil, nil, 1},
		{"hosted key differs", otherKey, false, nil, nil, nil, ErrOperationalKeyMismatch, 1},
		{"no key hosted", nil, false, nil, nil, nil, ErrOperationalKeyUnreachable, 1},
		{"host not trusted", key, true, nil, nil, nil, ErrOperationalKeyUnreachable, 1},
		{"wrong signature is refused before the fetch", key, false, nil, func(c *Challenge) []byte { return signNonce(otherPriv, c.Nonce) }, nil, ErrSignatureInvalid, 0},
		{"wrong nonce is refused before the fetch", key, false, func(*Challenge) string { return "nope" }, nil, nil, ErrChallengeMismatch, 0},
		{"replay is refused before the fetch", key, false, nil, nil, func(t *testing.T, r *Registry, c *Challenge) {
			if _, err := r.AnswerChallenge(t.Context(), c.FQDN, c.Nonce, signNonce(priv, c.Nonce)); err != nil {
				t.Fatal(err)
			}
		}, ErrTransition, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler := http.NotFoundHandler()
			if tt.hosted != nil {
				handler = jwksOf(tt.hosted)
			}
			_, https := tlsHost(t, handler, name)
			if tt.untrusted {
				https.RootCAs = x509.NewCertPool()
			}
			fetcher := &countingFetcher{KeyFetcher: https}
			r := newRegistry(t)
			r.KeyFetcher = fetcher
			_, challenge, err := r.Register(t.Context(), Registration{SelfManaged: true, Domain: name, OperationalKey: key})
			if err != nil {
				t.Fatal(err)
			}
			if tt.before != nil {
				tt.before(t, r, challenge)
			}
			nonce, sig := challenge.Nonce, signNonce(priv, challenge.Nonce)
			if tt.nonce != nil {
				nonce = tt.nonce(challenge)
			}
			if tt.sig != nil {
				sig = tt.sig(challenge)
			}
			agent, err := r.AnswerChallenge(t.Context(), name, nonce, sig)
			if fetcher.calls.Load() != tt.wantCalls {
				t.Fatalf("the host was fetched %d times, want %d", fetcher.calls.Load(), tt.wantCalls)
			}
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("AnswerChallenge = %v, want %v", err, tt.wantErr)
				}
				stored, _, err := r.Lookup(t.Context(), name)
				if err != nil {
					t.Fatal(err)
				}
				if !errors.Is(tt.wantErr, ErrTransition) && stored.State != StateProvisioning {
					t.Fatalf("state after a refusal = %s, want PROVISIONING", stored.State)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if agent.State != StateActive || !agent.SelfManaged {
				t.Fatalf("agent = %+v, want ACTIVE and self-managed", agent)
			}
		})
	}

	t.Run("managed agent never fetches", func(t *testing.T) {
		_, https := tlsHost(t, jwksOf(key), name)
		fetcher := &countingFetcher{KeyFetcher: https}
		r := newRegistry(t)
		r.KeyFetcher = fetcher
		_, challenge, err := r.Register(t.Context(), Registration{Name: "alice", OperationalKey: key})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.AnswerChallenge(t.Context(), challenge.FQDN, challenge.Nonce, signNonce(priv, challenge.Nonce)); err != nil {
			t.Fatal(err)
		}
		if fetcher.calls.Load() != 0 {
			t.Fatalf("a managed agent's challenge fetched %d times", fetcher.calls.Load())
		}
	})

	t.Run("default fetcher is https on the system roots", func(t *testing.T) {
		r := &Registry{Zone: "agents.example.test"}
		f, ok := r.keyFetcher().(*HTTPSKeyFetcher)
		if !ok || f.RootCAs != nil || len(f.Resolve) != 0 {
			t.Fatalf("default fetcher = %#v", r.keyFetcher())
		}
	})
}
