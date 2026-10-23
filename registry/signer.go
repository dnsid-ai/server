package registry

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"

	dnsidcrypto "github.com/dnsid-ai/server/crypto"
)

// EntitySigner holds the entity key: the key that signs every record this
// registry publishes and whose public half is served as the entity key
// document. It is a replaceable part, defined here because the registry
// is its consumer; FileSigner and MemorySigner are the two shipped.
type EntitySigner interface {
	// PublicJWK returns the public key as the JWK the entity key document
	// serves: kty OKP, crv Ed25519, x, kid and alg EdDSA. The kid is what
	// a verifier matches the record's signature to.
	PublicJWK() json.RawMessage
	// Sign returns the bare Ed25519 signature over message.
	Sign(message []byte) ([]byte, error)
}

// ed25519Signer is the one Ed25519 implementation behind FileSigner and
// MemorySigner: a private key and its public JWK, built once.
type ed25519Signer struct {
	priv ed25519.PrivateKey
	jwk  json.RawMessage
	kid  string
}

// newEd25519Signer builds a signer over priv, giving the public key its
// RFC 7638 thumbprint as kid and EdDSA as alg.
func newEd25519Signer(priv ed25519.PrivateKey) (*ed25519Signer, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("registry: entity key: %d-byte private key", len(priv))
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("registry: entity key: not an Ed25519 key")
	}
	if err := dnsidcrypto.CheckEd25519Point(pub); err != nil {
		return nil, fmt.Errorf("registry: entity key: %w", err)
	}
	key, err := jwk.Import(pub)
	if err != nil {
		return nil, fmt.Errorf("registry: entity key: %w", err)
	}
	sum, err := key.Thumbprint(crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("registry: entity key: %w", err)
	}
	kid := base64.RawURLEncoding.EncodeToString(sum)
	if err := key.Set(jwk.KeyIDKey, kid); err != nil {
		return nil, fmt.Errorf("registry: entity key: %w", err)
	}
	if err := key.Set(jwk.AlgorithmKey, jwa.EdDSA()); err != nil {
		return nil, fmt.Errorf("registry: entity key: %w", err)
	}
	raw, err := json.Marshal(key)
	if err != nil {
		return nil, fmt.Errorf("registry: entity key: %w", err)
	}
	return &ed25519Signer{priv: priv, jwk: raw, kid: kid}, nil
}

func (s *ed25519Signer) PublicJWK() json.RawMessage { return json.RawMessage(string(s.jwk)) }

func (s *ed25519Signer) Sign(message []byte) ([]byte, error) {
	return ed25519.Sign(s.priv, message), nil
}

// KID returns the key's RFC 7638 thumbprint, the kid the document serves.
func (s *ed25519Signer) KID() string { return s.kid }

// MemorySigner is an entity key generated at start and kept only in the
// process, for the local profile, which writes nothing to disk. Every
// start has a different key.
type MemorySigner struct{ *ed25519Signer }

// NewMemorySigner generates a fresh Ed25519 entity key.
func NewMemorySigner() (*MemorySigner, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("registry: generating the entity key: %w", err)
	}
	s, err := newEd25519Signer(priv)
	if err != nil {
		return nil, err
	}
	return &MemorySigner{s}, nil
}

// MemorySignerConfig is the memory block of the signer part in the
// configuration file (ADR 0003). It has no settings.
type MemorySignerConfig struct{}

// FileSigner is an entity key kept as one private Ed25519 JWK in a file
// under the data directory, so the same key signs across restarts.
type FileSigner struct {
	*ed25519Signer
	path string
}

// FileSignerConfig is the file block of the signer part in the
// configuration file (ADR 0003). The composition root decodes the block
// into it and passes Path to OpenFileSigner.
type FileSignerConfig struct {
	// Path is the key file. Empty means a file named by the composition
	// root under the data directory.
	Path string `yaml:"path"`
}

// OpenFileSigner reads the private JWK at path, or generates a key and
// writes it there with mode 0600 when no file exists, creating the
// directory above it. It returns an error for a file that is not a
// private Ed25519 JWK, so a corrupt or foreign file is never replaced.
func OpenFileSigner(path string) (*FileSigner, error) {
	raw, err := os.ReadFile(path)
	switch {
	case err == nil:
		priv, err := parsePrivateJWK(raw)
		if err != nil {
			return nil, fmt.Errorf("registry: entity key file %s: %w", path, err)
		}
		s, err := newEd25519Signer(priv)
		if err != nil {
			return nil, fmt.Errorf("registry: entity key file %s: %w", path, err)
		}
		return &FileSigner{ed25519Signer: s, path: path}, nil
	case errors.Is(err, fs.ErrNotExist):
	default:
		return nil, fmt.Errorf("registry: entity key file: %w", err)
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("registry: generating the entity key: %w", err)
	}
	s, err := newEd25519Signer(priv)
	if err != nil {
		return nil, err
	}
	raw, err = privateJWK(priv, s.kid)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("registry: entity key file: %w", err)
	}
	// O_EXCL, so two starts on one directory cannot both write a key and
	// a second one reads what the first wrote.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return OpenFileSigner(path)
	}
	if err != nil {
		return nil, fmt.Errorf("registry: entity key file: %w", err)
	}
	if _, err := f.Write(append(raw, '\n')); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("registry: entity key file %s: %w", path, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("registry: entity key file %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("registry: entity key file %s: %w", path, err)
	}
	return &FileSigner{ed25519Signer: s, path: path}, nil
}

// Path is the file the key is kept in.
func (s *FileSigner) Path() string { return s.path }

// privateJWK encodes priv as a private OKP JWK with d, the seed, and x,
// plus the kid and alg the public half is served with.
func privateJWK(priv ed25519.PrivateKey, kid string) ([]byte, error) {
	key, err := jwk.Import(priv)
	if err != nil {
		return nil, fmt.Errorf("registry: entity key: %w", err)
	}
	if err := key.Set(jwk.KeyIDKey, kid); err != nil {
		return nil, fmt.Errorf("registry: entity key: %w", err)
	}
	if err := key.Set(jwk.AlgorithmKey, jwa.EdDSA()); err != nil {
		return nil, fmt.Errorf("registry: entity key: %w", err)
	}
	raw, err := json.Marshal(key)
	if err != nil {
		return nil, fmt.Errorf("registry: entity key: %w", err)
	}
	return raw, nil
}

// parsePrivateJWK reads a private Ed25519 JWK and returns the key, with
// x checked against d so a file edited by hand cannot serve a public key
// that does not match what signs.
func parsePrivateJWK(raw []byte) (ed25519.PrivateKey, error) {
	key, err := jwk.ParseKey(raw)
	if err != nil {
		return nil, err
	}
	okp, ok := key.(jwk.OKPPrivateKey)
	if !ok {
		return nil, errors.New("not a private OKP JWK")
	}
	if crv, ok := okp.Crv(); !ok || crv != jwa.Ed25519() {
		return nil, fmt.Errorf("curve %s is not Ed25519", crv)
	}
	var priv ed25519.PrivateKey
	if err := jwk.Export(key, &priv); err != nil {
		return nil, err
	}
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%d-byte private key", len(priv))
	}
	x, _ := okp.X()
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok || !pub.Equal(ed25519.PublicKey(x)) {
		return nil, errors.New("x does not match d")
	}
	return priv, nil
}
