package conformance

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"time"
)

// SelfManagedHost is what the self-managed suite needs to play an agent
// that hosts its own operational key over HTTPS. It holds a domain to
// register names below, a listener the registry under test can reach
// for those names, and a throwaway CA, with its key, to sign the host's
// certificate with. The runner's flags fill it; the registry is told
// separately to
// dial the listener for the domain and to trust the CA. A target whose
// host is not Ready makes the scenarios that host report
// CodeMissingSelfManagedHost.
type SelfManagedHost struct {
	// Domain is the name the runner's agents register below, one label
	// each, such as conformance-1a2b3c4d.self-managed.example.test.
	Domain string
	// Listener accepts the registry's connections to the host. The
	// scenario that hosts serves TLS on it and closes it when done. Nil
	// means the suite cannot host.
	Listener net.Listener
	// CA is the throwaway CA, certificate and private key, that signs the
	// host's certificate. The zero value means the suite cannot host.
	CA tls.Certificate
}

// Ready reports whether the host can be served: a domain, a listener and
// a CA with a private key.
func (h SelfManagedHost) Ready() bool {
	return h.Domain != "" && h.Listener != nil && len(h.CA.Certificate) > 0 && h.CA.PrivateKey != nil
}

// CodeMissingSelfManagedHost is the precondition code for a scenario that
// must host an agent's operational key when the runner was not given a
// listener and a CA to do it with.
const CodeMissingSelfManagedHost = "missing_self_managed_host"

// NewSelfManagedCA generates a throwaway CA for the runner's agent host:
// a P-256 key and a self-signed certificate valid for a day, with Leaf
// set. Write it with WriteSelfManagedCA so the registry under test can be
// started trusting it, and load it back with LoadSelfManagedCA.
func NewSelfManagedCA() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generating the CA key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("choosing a serial: %w", err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "dnsid-conformance throwaway CA"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("signing the CA certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}

// WriteSelfManagedCA writes the CA's certificate to certPath and its
// private key to keyPath, both PEM, the key readable by its owner only.
// certPath is what the registry under test is pointed at; keyPath stays
// with the runner.
func WriteSelfManagedCA(ca tls.Certificate, certPath, keyPath string) error {
	if len(ca.Certificate) == 0 || ca.PrivateKey == nil {
		return errors.New("the CA has no certificate or no key")
	}
	key, err := x509.MarshalPKCS8PrivateKey(ca.PrivateKey)
	if err != nil {
		return fmt.Errorf("encoding the CA key: %w", err)
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Certificate[0]})
	if err := os.WriteFile(certPath, cert, 0o644); err != nil {
		return fmt.Errorf("writing the CA certificate: %w", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0o600); err != nil {
		return fmt.Errorf("writing the CA key: %w", err)
	}
	return nil
}

// LoadSelfManagedCA reads a CA WriteSelfManagedCA wrote, or any PEM
// certificate and key pair whose certificate can sign others.
func LoadSelfManagedCA(certPath, keyPath string) (tls.Certificate, error) {
	ca, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("loading the CA: %w", err)
	}
	if ca.Leaf == nil {
		if ca.Leaf, err = x509.ParseCertificate(ca.Certificate[0]); err != nil {
			return tls.Certificate{}, fmt.Errorf("loading the CA: %w", err)
		}
	}
	if !ca.Leaf.IsCA {
		return tls.Certificate{}, fmt.Errorf("loading the CA: %s is not a CA certificate", certPath)
	}
	return ca, nil
}
