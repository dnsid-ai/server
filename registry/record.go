package registry

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
)

// Paths of the documents an agent's record points at, each on the host
// the record names for it. The draft fixes the hosts, not the paths; these
// are this server's choice and reach a relying party only through the
// record and the publication_config of the reference API.
const (
	// OperationalKeyPath is the ku document on the agent's own name: the
	// path dnsid-go's own agents use.
	OperationalKeyPath = "/.well-known/jwks.json"
	// EntityKeyPath is the ek document on the entity's host.
	EntityKeyPath = "/.well-known/dnsid-ek.json"
	// StatusPathPrefix is the su document on the base URL, followed by
	// the agent's name.
	StatusPathPrefix = "/status/"
)

// DefaultLogScope is the DNSid log scope written into lr references when
// Hosting names none: testnet, which verifiers accept without a witness
// quorum.
const DefaultLogScope = "testnet"

// defaultLogPath is where the log is published under the base URL when
// Hosting names no log prefix.
const defaultLogPath = "/log"

// ErrEntityKey is matched when the entity key cannot sign a record: it is
// not an Ed25519 key.
var ErrEntityKey = errors.New("entity key is not an Ed25519 key")

// Hosting says where the documents an agent's record points at are
// served, so the registry can write their URLs into the record. Every
// field has a working default, and together the defaults put everything
// on the managed zone. An operator who sets nothing gets gi and ek on the
// zone, ku on each agent's name below it, and su and lr on https://<zone>.
type Hosting struct {
	// Scheme of the ku and ek URLs, on the agent's and the entity's own
	// names. Empty means the base URL's scheme, so the local profile's
	// http base URL gives http URLs a local resolver can follow, and https
	// when there is no base URL either, which is what the draft requires
	// of a deployed registry.
	Scheme string
	// Port of the ku and ek URLs, on the agent's and the entity's names,
	// for when whatever terminates TLS for those names listens on a port
	// other than the scheme's, as the developer environment's one
	// listener does. Empty means none: the URLs are on the scheme's own
	// port, which is what a deployed registry behind an ingress wants.
	Port string
	// BaseURL is the origin this server is reached at, scheme and host,
	// no path, no trailing slash: where su is served and, by default,
	// the log. Empty means https://<zone>.
	BaseURL string
	// LogPrefix is the URL the transparency log is published at, the
	// prefix every lr names. Empty means <BaseURL>/log.
	LogPrefix string
	// LogScope is the DNSid log scope of every lr: public, testnet or
	// private-<name>. Empty means DefaultLogScope.
	LogScope string
}

// entity is the accountable entity: Entity, or the zone when none is set.
func (r *Registry) entity() string {
	if r.Entity != "" {
		return r.Entity
	}
	return r.Zone
}

// scheme is the scheme of the URLs on the agent's and the entity's names.
func (r *Registry) scheme() string {
	if r.Hosting.Scheme != "" {
		return r.Hosting.Scheme
	}
	u, err := url.Parse(r.Hosting.BaseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return "https"
	}
	return u.Scheme
}

// baseURL is the origin su and the log live on, with no trailing slash.
func (r *Registry) baseURL() string {
	if r.Hosting.BaseURL != "" {
		return strings.TrimRight(r.Hosting.BaseURL, "/")
	}
	return "https://" + r.Zone
}

func (r *Registry) logPrefix() string {
	if r.Hosting.LogPrefix != "" {
		return strings.TrimRight(r.Hosting.LogPrefix, "/")
	}
	return r.baseURL() + defaultLogPath
}

func (r *Registry) logScope() string {
	if r.Hosting.LogScope != "" {
		return r.Hosting.LogScope
	}
	return DefaultLogScope
}

// hostOrigin is the origin of a document served on one of the names the
// registry publishes documents on: the scheme, the name and the port when
// Hosting names one.
func (r *Registry) hostOrigin(host string) string {
	if r.Hosting.Port != "" {
		host = net.JoinHostPort(host, r.Hosting.Port)
	}
	return r.scheme() + "://" + host
}

// OperationalKeyURL is the agent's ku URL: OperationalKeyPath on the
// agent's own name, never on the base URL's host.
func (r *Registry) OperationalKeyURL(fqdn string) string {
	return r.hostOrigin(fqdn) + OperationalKeyPath
}

// AgentKeyURL is the ku URL of the agent's record. For a managed agent it
// is OperationalKeyURL: this server serves the key on the scheme it is
// reached by. For a self-managed agent it is https on the agent's own
// name: the registry fetches the key over TLS whatever scheme it is
// itself reached by.
func (r *Registry) AgentKeyURL(a *Agent) string {
	if a.SelfManaged {
		return "https://" + a.FQDN + OperationalKeyPath
	}
	return r.OperationalKeyURL(a.FQDN)
}

// EntityKeyURL is the ek URL of every record: EntityKeyPath on the
// entity's host, which is the gi domain itself, as the draft requires it
// to be at or under gi.
func (r *Registry) EntityKeyURL() string {
	return r.hostOrigin(r.entity()) + EntityKeyPath
}

// StatusURL is the agent's su URL: StatusPathPrefix and the agent's name
// on the base URL.
func (r *Registry) StatusURL(fqdn string) string {
	return r.baseURL() + StatusPathPrefix + url.PathEscape(fqdn)
}

// LogRef is the agent's lr tag: c2sp-tlog:<scope>:<log prefix>#<stream>,
// the agent's own lifecycle stream in this server's log, in the form
// dnsid-go's c2sptlog reference parses. It fails when the hosting
// configuration cannot make a valid reference, such as a log prefix that
// is not an absolute URL.
func (r *Registry) LogRef(a *Agent) (string, error) {
	ref := c2sptlog.Reference{Scope: r.logScope(), LogPrefix: r.logPrefix(), StreamID: a.LogStream}
	if err := ref.Validate(); err != nil {
		return "", fmt.Errorf("registry: log reference for %s: %w", a.FQDN, err)
	}
	return ref.String(), nil
}

// LogEntryRef is the final event reference of the entry at index in the
// agent's stream, <lr>@<index>, which a submission result reports.
func (r *Registry) LogEntryRef(a *Agent, index uint64) (string, error) {
	ref := c2sptlog.Reference{Scope: r.logScope(), LogPrefix: r.logPrefix(), StreamID: a.LogStream}
	if err := ref.Validate(); err != nil {
		return "", fmt.Errorf("registry: log reference for %s: %w", a.FQDN, err)
	}
	return string(ref.FinalEventRef(index)), nil
}

// newStreamID returns the opaque identifier of a new agent's lifecycle
// stream in the log, as dnsid-go generates one.
func newStreamID() (string, error) {
	id, err := c2sptlog.GenerateStreamID()
	if err != nil {
		return "", fmt.Errorf("registry: assigning a log stream: %w", err)
	}
	return id, nil
}

// UnsignedRecord builds the agent's _dnsid record without its signature.
// It holds the draft-01 profile's required tags, with gi the entity, ek on
// the entity's host, ku on the agent's name, su on the base URL and lr the
// agent's stream in this server's log. Record signs it.
func (r *Registry) UnsignedRecord(a *Agent) (*dnsid.TXTRecord, error) {
	lr, err := r.LogRef(a)
	if err != nil {
		return nil, err
	}
	return &dnsid.TXTRecord{
		Version:      dnsid.DefaultPublishProfile,
		GovernanceID: r.entity(),
		EntityKeyURI: r.EntityKeyURL(),
		KeyURI:       r.AgentKeyURL(a),
		LogRef:       lr,
		StatusURI:    r.StatusURL(a.FQDN),
	}, nil
}

// Record builds the agent's _dnsid record and signs it with the entity
// key: sg is the Ed25519 signature over the canonical content, as
// unpadded base64url, which is the draft-01 encoding dnsid-go verifies.
// The result marshals to the TXT value a DNSProvider publishes.
func (r *Registry) Record(a *Agent) (*dnsid.TXTRecord, error) {
	rec, err := r.UnsignedRecord(a)
	if err != nil {
		return nil, err
	}
	if err := r.SignRecord(rec); err != nil {
		return nil, err
	}
	return rec, nil
}

// RecordTXT is the agent's signed record as the one TXT value published at
// _dnsid.<fqdn>. It fails when the record is not a valid draft-01
// record, which means the hosting configuration is incomplete.
func (r *Registry) RecordTXT(a *Agent) (string, error) {
	rec, err := r.Record(a)
	if err != nil {
		return "", err
	}
	txt, err := rec.MarshalTXT()
	if err != nil {
		return "", fmt.Errorf("registry: record for %s: %w", a.FQDN, err)
	}
	return txt, nil
}

// SignRecord sets rec's sg tag: the entity key's signature over the
// record's canonical content.
func (r *Registry) SignRecord(rec *dnsid.TXTRecord) error {
	signer, _, err := r.entityKey()
	if err != nil {
		return err
	}
	sig, err := signer.Sign(rand.Reader, rec.CanonicalContent(), crypto.Hash(0))
	if err != nil {
		return fmt.Errorf("registry: signing the record: %w", err)
	}
	rec.Signature = base64.RawURLEncoding.EncodeToString(sig)
	return nil
}

// VerifyRecordSignature checks that sig, an sg value, is the entity key's
// signature over canonical. A signature by any other key, or one that is
// not base64url, matches ErrSignatureInvalid.
func (r *Registry) VerifyRecordSignature(canonical []byte, sig string) error {
	_, pub, err := r.entityKey()
	if err != nil {
		return err
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(sig, "="))
	if err != nil {
		return fmt.Errorf("registry: %w: sg is not base64url: %w", ErrSignatureInvalid, err)
	}
	if !ed25519.Verify(pub, canonical, raw) {
		return fmt.Errorf("registry: %w: sg is not the entity key's signature", ErrSignatureInvalid)
	}
	return nil
}

// EntityJWK is the entity's public key as the ek JWKS serves it: an OKP
// Ed25519 key with kid its RFC 7638 thumbprint and alg EdDSA, the two
// members the draft-01 profile requires, and use sig.
func (r *Registry) EntityJWK() (map[string]json.RawMessage, error) {
	_, pub, err := r.entityKey()
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(map[string]string{
		"kty": "OKP",
		"crv": "Ed25519",
		"x":   base64.RawURLEncoding.EncodeToString(pub),
		"use": "sig",
	})
	if err != nil {
		return nil, fmt.Errorf("registry: encoding the entity key: %w", err)
	}
	return PublishedKey(raw)
}

// EntityKeyID is the kid of the entity key: its RFC 7638 thumbprint, the
// signingKid the reference API reports for every record.
func (r *Registry) EntityKeyID() (string, error) {
	jwk, err := r.EntityJWK()
	if err != nil {
		return "", err
	}
	var kid string
	if err := json.Unmarshal(jwk["kid"], &kid); err != nil {
		return "", fmt.Errorf("registry: entity key id: %w", err)
	}
	return kid, nil
}

// entityKey returns the signer and its Ed25519 public key. With no
// EntityKey configured a key is generated on first use and kept for the
// Registry's lifetime, so records sign and verify within one process; the
// composition root always configures one that survives a restart.
func (r *Registry) entityKey() (crypto.Signer, ed25519.PublicKey, error) {
	r.entityOnce.Do(func() {
		if r.EntityKey != nil {
			return
		}
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			r.entityErr = fmt.Errorf("registry: generating an entity key: %w", err)
			return
		}
		r.EntityKey = key
	})
	if r.entityErr != nil {
		return nil, nil, r.entityErr
	}
	pub, ok := r.EntityKey.Public().(ed25519.PublicKey)
	if !ok {
		return nil, nil, fmt.Errorf("registry: %w: %T", ErrEntityKey, r.EntityKey.Public())
	}
	return r.EntityKey, pub, nil
}
