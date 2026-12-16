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

package registry_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	signerfile "github.com/dnsid-ai/server/components/signer/file"
	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/testkeys"
)

const recordFQDN = "abababababababab.agents.example.test"

// recordLR is the lr of the agent's stream in the log openLog opens.
func recordLR(agent *registry.Agent) string {
	return "c2sp-tlog:public:" + issuancePrefix + "#" + agent.StreamID
}

// recordCanonical is the canonical content of the agent's record, without cu.
func recordCanonical(agent *registry.Agent) string {
	return "ek=https://example.test/.well-known/dnsid/entity.jwks;gi=example.test;" +
		"ku=https://" + recordFQDN + "/.well-known/jwks.json;" +
		"lr=" + recordLR(agent) + ";" +
		"su=https://registry.example.test/.well-known/dnsid/status/" + recordFQDN + ";v=dnsid-draft-01"
}

// otherKey is the ed25519-b fixture as an operational key: the one an
// agent registers under the fixture entity key, which it may not share.
func otherKey(t *testing.T) registry.OperationalKey {
	t.Helper()
	key, err := registry.ParseOperationalKey(testkeys.JWK(t, "ed25519-b"))
	require.NoError(t, err)
	return key
}

// fixtureSigner is a file signer over the ed25519-a-private fixture, so
// the signing key is known.
func fixtureSigner(t *testing.T) *signerfile.Signer {
	t.Helper()
	return fileSigner(t, "ed25519-a-private")
}

// fileSigner is a file signer over the named private fixture.
func fileSigner(t *testing.T, name string) *signerfile.Signer {
	t.Helper()
	path := filepath.Join(t.TempDir(), "entity.jwk")
	require.NoError(t, os.WriteFile(path, testkeys.JWK(t, name), 0o600))
	s, err := signerfile.Open(path)
	require.NoError(t, err)
	return s
}

// recordRegistry is a registry with the entity, the external URL and the
// fixture entity key, and an agent registered in it, with the
// capabilities URL when one is given.
func recordRegistry(t *testing.T, signer registry.EntitySigner, capabilities string) (*registry.Registry, *registry.Agent) {
	t.Helper()
	r := newRegistry(t, memoryStore(t), registry.Options{
		Zone: "agents.example.test", Entity: "example.test", ExternalURL: "https://registry.example.test", Signer: signer,
	})
	key := otherKey(t)
	agent, err := r.Create(context.Background(), registry.CreateRequest{FQDN: recordFQDN, OperationalKey: key, CapabilitiesURL: capabilities})
	require.NoError(t, err)
	require.Equal(t, recordFQDN, agent.FQDN)
	return r, agent
}

// TestRecord checks the unsigned record tag by tag against literal
// values and as dnsid-go reads canonical content: the current profile,
// the derived hosts, cu only when the agent has a capabilities URL, and
// nothing else.
func TestRecord(t *testing.T) {
	t.Run("without a capabilities URL", func(t *testing.T) {
		r, agent := recordRegistry(t, fixtureSigner(t), "")
		rec := r.Record(agent)
		assert.Equal(t, map[string]string{
			"v":  "dnsid-draft-01",
			"gi": "example.test",
			"ek": "https://example.test/.well-known/dnsid/entity.jwks",
			"ku": "https://" + recordFQDN + "/.well-known/jwks.json",
			"su": "https://registry.example.test/.well-known/dnsid/status/" + recordFQDN,
			"lr": recordLR(agent),
		}, dnsid.Tags(rec))
		assert.Equal(t, recordCanonical(agent), string(rec.CanonicalContent()))
		parsed, err := dnsid.ParseUnsignedCanonical(string(rec.CanonicalContent()))
		require.NoError(t, err, "a client parses the canonical content")
		assert.Equal(t, dnsid.Tags(rec), dnsid.Tags(parsed))
	})
	t.Run("with a capabilities URL", func(t *testing.T) {
		r, agent := recordRegistry(t, fixtureSigner(t), "https://alice.example.test/caps")
		rec := r.Record(agent)
		assert.Equal(t, "https://alice.example.test/caps", dnsid.Tags(rec)["cu"])
		assert.Equal(t, "cu=https://alice.example.test/caps;"+recordCanonical(agent), string(rec.CanonicalContent()))
		_, err := dnsid.ParseUnsignedCanonical(string(rec.CanonicalContent()))
		require.NoError(t, err)
	})
}

// TestSignedRecord checks the TXT value the way a relying party does:
// dnsid-go parses it, it validates for the agent, and sg is a bare
// Ed25519 signature over the canonical content by the key the entity
// key document serves. The record is a function of the agent and the
// configuration, so a second build is byte for byte the same.
func TestSignedRecord(t *testing.T) {
	signer := fixtureSigner(t)
	r, agent := recordRegistry(t, signer, "https://alice.example.test/caps")
	value, err := r.SignedRecord(agent)
	require.NoError(t, err)

	rec, err := dnsid.ParseTXTRecord(value)
	require.NoError(t, err, "a relying party parses the value")
	require.NoError(t, rec.Validate(recordFQDN))
	assert.Equal(t, string(r.Record(agent).CanonicalContent()), string(rec.CanonicalContent()))
	assert.True(t, strings.HasPrefix(value, "v=dnsid-draft-01;"), "the TXT value puts v first: %s", value)
	assert.NotContains(t, rec.Signature, "=", "base64url without padding")
	sig, err := base64.RawURLEncoding.DecodeString(rec.Signature)
	require.NoError(t, err)
	require.Len(t, sig, ed25519.SignatureSize)
	assert.True(t, ed25519.Verify(testkeys.Public(t, "ed25519-a"), rec.CanonicalContent(), sig), "the signature verifies against the entity key")

	entityKey, err := json.Marshal(r.EntityKey())
	require.NoError(t, err)
	set, err := dnsid.ParseJWKS([]byte(`{"keys":[` + string(entityKey) + `]}`))
	require.NoError(t, err)
	served, err := set.CurrentRecordSigningKey(rec.Version)
	require.NoError(t, err, "dnsid-go picks the record-signing key from the entity key document")
	assert.Equal(t, testkeys.Thumbprint(t, "ed25519-a"), served.Kid())
	var pub ed25519.PublicKey
	require.NoError(t, jwk.Export(served.Raw(), &pub))
	assert.True(t, ed25519.Verify(pub, rec.CanonicalContent(), sig), "the signature verifies against the served key")

	again, err := r.SignedRecord(agent)
	require.NoError(t, err)
	assert.Equal(t, value, again, "a second build gives the same bytes")
}

// failingSigner serves a key and, once its first good signatures are
// spent, cannot sign or signs with the wrong size, for the error paths.
type failingSigner struct {
	registry.EntitySigner
	good *int
	sig  []byte
	err  error
}

func (s failingSigner) Sign(msg []byte) ([]byte, error) {
	if s.good != nil && *s.good > 0 {
		*s.good--
		return s.EntitySigner.Sign(msg)
	}
	return s.sig, s.err
}

// TestSignedRecordSignerFailure checks that New refuses a signer that
// fails its probe, and the error paths of signing with one that fails
// later.
func TestSignedRecordSignerFailure(t *testing.T) {
	key := fixtureSigner(t)
	_, err := newWithDefaults(t, memoryStore(t), registry.Options{Zone: "agents.example.test",
		Signer: failingSigner{EntitySigner: key, sig: make([]byte, ed25519.SignatureSize)}})
	assert.ErrorContains(t, err, "does not verify", "a signature of the right size by no key it serves")
	for name, signer := range map[string]failingSigner{
		"an error":     {EntitySigner: key, err: errors.New("hsm is away")},
		"a short sig":  {EntitySigner: key, sig: []byte("short")},
		"no signature": {EntitySigner: key},
	} {
		t.Run(name, func(t *testing.T) {
			opts := registry.Options{Zone: "agents.example.test", Entity: "example.test", ExternalURL: "https://registry.example.test", Signer: signer}
			_, err := newWithDefaults(t, memoryStore(t), opts)
			assert.ErrorContains(t, err, "entity key")
			if signer.err != nil {
				assert.ErrorIs(t, err, signer.err)
			}

			probe := 1
			signer.good = &probe
			opts.Signer = signer
			r := newRegistry(t, memoryStore(t), opts)
			_, err = r.SignedRecord(registry.NewAgent(recordFQDN, t0))
			assert.ErrorContains(t, err, "signing the record for "+recordFQDN)
			if signer.err != nil {
				assert.ErrorIs(t, err, signer.err)
			}
		})
	}
}

// TestNewRequiresKey checks that a signer serving the zero PublicJWK, the
// only one without a kid, fails New, since the entity key document names
// the record-signing key by kid.
func TestNewRequiresKey(t *testing.T) {
	_, err := newWithDefaults(t, memoryStore(t), registry.Options{Zone: "agents.example.test", Signer: noKeySigner{}})
	assert.ErrorContains(t, err, "serves no key")
	assert.Equal(t, "_dnsid.alice.agents.example.test.", registry.RecordName("alice.agents.example.test"))
	assert.Equal(t, 300, registry.RecordTTL)
}

// TestNewRequiresEd25519 checks that New refuses a signer serving an ES256
// key, since the record signature is Ed25519 only.
func TestNewRequiresEd25519(t *testing.T) {
	key, err := registry.ParseOperationalKey(testkeys.JWK(t, "p256-a"))
	require.NoError(t, err)
	_, err = newWithDefaults(t, memoryStore(t), registry.Options{Zone: "agents.example.test", Signer: es256Signer{key.PublicJWK}})
	assert.ErrorContains(t, err, "the signer's key is ES256, want EdDSA")
}

// es256Signer serves an ES256 key and signs nothing.
type es256Signer struct{ key registry.PublicJWK }

func (s es256Signer) PublicJWK() registry.PublicJWK { return s.key }
func (es256Signer) Sign([]byte) ([]byte, error)     { return nil, errors.New("not a signer") }

// noKeySigner serves no key and signs nothing.
type noKeySigner struct{}

func (noKeySigner) PublicJWK() registry.PublicJWK { return registry.PublicJWK{} }
func (noKeySigner) Sign([]byte) ([]byte, error)   { return nil, errors.New("not a signer") }
