package registry_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/sqlite"
)

// rawJWK is a fresh Ed25519 operational key as dnsid-go sends it, and
// the raw public key it holds.
func rawJWK(t *testing.T) (json.RawMessage, ed25519.PublicKey) {
	t.Helper()
	kp := dnsid.GenerateEd25519KeyProvider()
	raw, err := json.Marshal(kp.JWK())
	require.NoError(t, err)
	var decoded struct {
		X string `json:"x"`
	}
	require.NoError(t, json.Unmarshal(raw, &decoded))
	pub, err := base64.RawURLEncoding.DecodeString(decoded.X)
	require.NoError(t, err)
	return raw, pub
}

// publicJWK is rawJWK parsed, as a CreateRequest carries it.
func publicJWK(t *testing.T) (registry.OperationalKey, ed25519.PublicKey) {
	t.Helper()
	raw, pub := rawJWK(t)
	key, err := registry.ParseOperationalKey(raw)
	require.NoError(t, err)
	return key, pub
}

func memoryStore(t *testing.T) *sqlite.Store {
	t.Helper()
	s, err := sqlite.Open(sqlite.Memory)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// fixedRand hands out the same bytes forever, so the assigned name and
// the nonce are known.
func fixedRand(b byte) *strings.Reader {
	return strings.NewReader(strings.Repeat(string([]byte{b}), 1024))
}

func newRegistry(t *testing.T, store registry.Store, opts registry.Options) *registry.Registry {
	t.Helper()
	if opts.Zone == "" {
		opts.Zone = "agents.example.test"
	}
	if opts.Now == nil {
		opts.Now = func() time.Time { return t0 }
	}
	if opts.Rand == nil {
		opts.Rand = fixedRand(0xab)
	}
	r, err := registry.New(store, opts)
	require.NoError(t, err)
	return r
}

func TestNew(t *testing.T) {
	store := memoryStore(t)
	r, err := registry.New(store, registry.Options{Zone: "Agents.Example.Test."})
	require.NoError(t, err)
	assert.Equal(t, "agents.example.test", r.Zone(), "the zone is normalised")
	assert.Equal(t, "agents.example.test", r.Entity(), "the entity defaults to the zone")

	r, err = registry.New(store, registry.Options{Zone: "agents.example.test", Entity: "Example.Test"})
	require.NoError(t, err)
	assert.Equal(t, "example.test", r.Entity())

	_, err = registry.New(store, registry.Options{})
	assert.ErrorContains(t, err, "zone is required")
	_, err = registry.New(store, registry.Options{Zone: "not a zone"})
	assert.ErrorContains(t, err, "zone")
	_, err = registry.New(store, registry.Options{Zone: "agents.example.test", Entity: "not an entity"})
	assert.ErrorContains(t, err, "entity")
	_, err = registry.New(nil, registry.Options{Zone: "agents.example.test"})
	assert.ErrorContains(t, err, "store is required")
}

// TestCreate is the create path: the agent is stored in PROVISIONING with
// its key, a challenge with the configured expiry is outstanding, and the
// name is the one assigned or the one asked for.
func TestCreate(t *testing.T) {
	store := memoryStore(t)
	r := newRegistry(t, store, registry.Options{ChallengeTTL: 2 * time.Minute})
	key, pub := publicJWK(t)

	agent, challenge, err := r.Create(context.Background(), registry.CreateRequest{
		Name:            "Alice's agent",
		CapabilitiesURL: "https://alice.example.test/capabilities",
		OperationalKey:  key,
	})
	require.NoError(t, err)
	assert.Equal(t, "abababababababab.agents.example.test", agent.FQDN, "the assigned name is a hex label under the zone")
	assert.Equal(t, dnsidlog.AgentStateProvisioning, agent.State)
	assert.WithinDuration(t, t0, agent.LastTransitionAt, 0)
	assert.Equal(t, "Alice's agent", agent.Name)
	assert.Equal(t, "https://alice.example.test/capabilities", agent.CapabilitiesURL)
	assert.Equal(t, pub, agent.OperationalKey.Public(), "the stored key is the one sent")

	require.NotNil(t, challenge)
	assert.Equal(t, agent.FQDN, challenge.FQDN)
	assert.Equal(t, base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0xab}, 32)), challenge.Nonce)
	assert.WithinDuration(t, t0.Add(2*time.Minute), challenge.ExpiresAt, 0)
	assert.False(t, challenge.Expired(t0.Add(time.Minute)))
	assert.True(t, challenge.Expired(t0.Add(2*time.Minute)))

	stored, err := store.GetAgent(context.Background(), agent.FQDN)
	require.NoError(t, err)
	assert.Equal(t, dnsidlog.AgentStateProvisioning, stored.State, "the store holds the agent in PROVISIONING")
	assert.True(t, stored.OperationalKey.Equal(key), "the store holds the key as accepted")
	storedChallenge, err := store.GetChallenge(context.Background(), agent.FQDN)
	require.NoError(t, err)
	assert.Equal(t, challenge.Nonce, storedChallenge.Nonce)

	// A second agent with the same randomness collides on the name.
	_, _, err = r.Create(context.Background(), registry.CreateRequest{OperationalKey: key})
	assert.ErrorIs(t, err, registry.ErrAgentExists)
}

func TestCreateWithDomain(t *testing.T) {
	store := memoryStore(t)
	r := newRegistry(t, store, registry.Options{})
	key, _ := publicJWK(t)

	agent, _, err := r.Create(context.Background(), registry.CreateRequest{Domain: "Alice.Agents.Example.Test.", OperationalKey: key})
	require.NoError(t, err)
	assert.Equal(t, "alice.agents.example.test", agent.FQDN, "the requested domain is normalised")

	agent, _, err = r.Create(context.Background(), registry.CreateRequest{Domain: "deep.er.agents.example.test", OperationalKey: key})
	require.NoError(t, err)
	assert.Equal(t, "deep.er.agents.example.test", agent.FQDN, "a name more than one label below the zone is accepted")

	_, _, err = r.Create(context.Background(), registry.CreateRequest{Domain: "alice.agents.example.test", OperationalKey: key})
	assert.ErrorIs(t, err, registry.ErrAgentExists, "the same name again")

	for _, domain := range []string{"agents.example.test", "alice.example.test", "alice.agents.example.test.evil.test", "agents.example.test.evil.test"} {
		_, _, err = r.Create(context.Background(), registry.CreateRequest{Domain: domain, OperationalKey: key})
		assert.ErrorIsf(t, err, registry.ErrDomainOutsideZone, "Create(%q)", domain)
	}
	for _, domain := range []string{"not a name", "-bad.agents.example.test", strings.Repeat("a", 64) + ".agents.example.test"} {
		_, _, err = r.Create(context.Background(), registry.CreateRequest{Domain: domain, OperationalKey: key})
		assert.ErrorIsf(t, err, registry.ErrInvalidDomain, "Create(%q)", domain)
	}

	all, err := store.ListAgents(context.Background())
	require.NoError(t, err)
	assert.Len(t, all, 2, "nothing was stored for a refused request")
}

func TestCreateRefusesBadKeys(t *testing.T) {
	store := memoryStore(t)
	r := newRegistry(t, store, registry.Options{})
	_, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	private := `{"kty":"OKP","crv":"Ed25519","x":"` + base64.RawURLEncoding.EncodeToString(priv.Public().(ed25519.PublicKey)) +
		`","d":"` + base64.RawURLEncoding.EncodeToString(priv.Seed()) + `"}`
	es256, err := json.Marshal(dnsid.GenerateES256KeyProvider().JWK())
	require.NoError(t, err)
	okp, _ := rawJWK(t)
	wrongAlg := strings.Replace(string(okp), `"alg":"EdDSA"`, `"alg":"ES256"`, 1)
	require.NotEqual(t, string(okp), wrongAlg, "the fixture carries alg")

	cases := map[string]json.RawMessage{
		"missing":        nil,
		"empty":          json.RawMessage(``),
		"not json":       json.RawMessage(`nope`),
		"not a jwk":      json.RawMessage(`{"hello":"world"}`),
		"private key":    json.RawMessage(private),
		"ES256":          es256,
		"wrong alg":      json.RawMessage(wrongAlg),
		"wrong curve":    json.RawMessage(`{"kty":"OKP","crv":"X25519","x":"hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo"}`),
		"symmetric":      json.RawMessage(`{"kty":"oct","k":"AAAA"}`),
		"short x":        json.RawMessage(`{"kty":"OKP","crv":"Ed25519","x":"AAAA"}`),
		"x not base64":   json.RawMessage(`{"kty":"OKP","crv":"Ed25519","x":"!!!"}`),
		"a set, not key": json.RawMessage(`{"keys":[` + string(okp) + `]}`),
		// The identity point: a key for which a zero signature verifies
		// over any message (crypto.CheckEd25519Point).
		"small order": json.RawMessage(`{"kty":"OKP","crv":"Ed25519","x":"AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`),
		// y = p, an encoding of the point y = 0 that is not its canonical one.
		"non-canonical": json.RawMessage(`{"kty":"OKP","crv":"Ed25519","x":"7f_______________________________________38"}`),
		// A key declared for something other than verifying signatures.
		"use enc":           json.RawMessage(withMember(okp, `"use":"enc"`)),
		"use unknown":       json.RawMessage(withMember(okp, `"use":"whatever"`)),
		"key_ops sign only": json.RawMessage(withMember(okp, `"key_ops":["sign"]`)),
		"key_ops encrypt":   json.RawMessage(withMember(okp, `"key_ops":["encrypt","decrypt"]`)),
		"key_ops empty":     json.RawMessage(withMember(okp, `"key_ops":[]`)),
	}
	for name, key := range cases {
		t.Run(name, func(t *testing.T) {
			parsed, err := registry.ParseOperationalKey(key)
			assert.ErrorIs(t, err, registry.ErrInvalidOperationalKey)
			assert.True(t, parsed.IsZero(), "a refused key is the zero value")
		})
	}
	// The zero value, which is all a refused key leaves, is no key.
	_, _, err = r.Create(context.Background(), registry.CreateRequest{})
	assert.ErrorIs(t, err, registry.ErrInvalidOperationalKey)
	all, err := store.ListAgents(context.Background())
	require.NoError(t, err)
	assert.Empty(t, all, "nothing was stored for a refused key")
}

// TestCreateChecksCapabilitiesURL: the URL goes into the signed record,
// so it is refused at registration when the record could not carry it
// or a verifier would not fetch it. Empty is fine.
func TestCreateChecksCapabilitiesURL(t *testing.T) {
	store := memoryStore(t)
	r := newRegistry(t, store, registry.Options{})
	key, _ := publicJWK(t)

	for i, ok := range []string{
		"",
		"https://alice.example.test/caps",
		"https://alice.example.test/caps?v=2&format=json",
		"https://alice.example.test:8443/.well-known/agent.json",
		"https://xn--bcher-kva.example/caps",
	} {
		// Each under its own name: the fixed randomness assigns one name.
		domain := strings.Repeat("a", i+1) + ".agents.example.test"
		agent, _, err := r.Create(context.Background(), registry.CreateRequest{Domain: domain, OperationalKey: key, CapabilitiesURL: ok})
		if assert.NoErrorf(t, err, "CapabilitiesURL %q", ok) {
			assert.Equal(t, ok, agent.CapabilitiesURL, "stored as sent")
		}
	}
	for name, bad := range map[string]string{
		"http":         "http://alice.example.test/caps",
		"relative":     "/caps",
		"no host":      "https:///caps",
		"scheme only":  "https:",
		"userinfo":     "https://user:pw@alice.example.test/caps",
		"fragment":     "https://alice.example.test/caps#section",
		"space":        "https://alice.example.test/my caps",
		"semicolon":    "https://alice.example.test/caps;v=2",
		"non-ascii":    "https://alice.example.test/bücher",
		"control byte": "https://alice.example.test/caps\n",
		"not a url":    "https://alice.example.test/%zz",
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := r.Create(context.Background(), registry.CreateRequest{OperationalKey: key, CapabilitiesURL: bad})
			assert.ErrorIs(t, err, registry.ErrInvalidCapabilitiesURL)
		})
	}
	all, err := store.ListAgents(context.Background())
	require.NoError(t, err)
	assert.Len(t, all, 5, "only the accepted URLs were stored")
}

// withMember returns the JWK with the given member replacing any use and
// key_ops it carries.
func withMember(key json.RawMessage, member string) string {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(key, &m); err != nil {
		panic(err)
	}
	delete(m, "use")
	delete(m, "key_ops")
	out, err := json.Marshal(m)
	if err != nil {
		panic(err)
	}
	return string(out[:len(out)-1]) + "," + member + "}"
}

// TestParseOperationalKeyUsage: use and key_ops can be absent, and when
// present must name signature verification.
func TestParseOperationalKeyUsage(t *testing.T) {
	okp, pub := rawJWK(t)
	for name, member := range map[string]string{
		"use sig":             `"use":"sig"`,
		"key_ops verify":      `"key_ops":["verify"]`,
		"key_ops verify+sign": `"key_ops":["sign","verify"]`,
		"key_ops unknown op":  `"key_ops":["verify","launch"]`,
		"both":                `"use":"sig","key_ops":["verify"]`,
	} {
		t.Run(name, func(t *testing.T) {
			key, err := registry.ParseOperationalKey(json.RawMessage(withMember(okp, member)))
			require.NoError(t, err)
			assert.Equal(t, pub, key.Public())
		})
	}
}

// TestCreateAcceptsMinimalKey checks that a bare public JWK, with no kid,
// alg or use, is enough: those are the sender's choice.
func TestCreateAcceptsMinimalKey(t *testing.T) {
	r := newRegistry(t, memoryStore(t), registry.Options{})
	pub, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	minimal, err := registry.ParseOperationalKey(json.RawMessage(`{"kty":"OKP","crv":"Ed25519","x":"` + base64.RawURLEncoding.EncodeToString(pub) + `"}`))
	require.NoError(t, err)
	assert.Empty(t, minimal.KID(), "no kid was sent")
	agent, _, err := r.Create(context.Background(), registry.CreateRequest{OperationalKey: minimal})
	require.NoError(t, err)
	assert.Equal(t, pub, agent.OperationalKey.Public())
}

// failingChallenges is a Store whose CreateChallenge fails, inside and
// outside a transaction.
type failingChallenges struct {
	registry.Store
	err error
}

func (f *failingChallenges) CreateChallenge(context.Context, *registry.Challenge) error {
	return f.err
}

func (f *failingChallenges) InTransaction(ctx context.Context, fn func(tx registry.Store) error) error {
	return f.Store.InTransaction(ctx, func(tx registry.Store) error {
		return fn(&failingChallenges{Store: tx, err: f.err})
	})
}

// TestCreateRollsBackWithoutChallenge is the transaction check: when the
// challenge cannot be stored, the agent is not stored either, so no agent
// is ever visible without a challenge to answer.
func TestCreateRollsBackWithoutChallenge(t *testing.T) {
	store := memoryStore(t)
	boom := errors.New("boom")
	r := newRegistry(t, &failingChallenges{Store: store, err: boom}, registry.Options{})
	key, _ := publicJWK(t)

	agent, challenge, err := r.Create(context.Background(), registry.CreateRequest{OperationalKey: key})
	require.ErrorIs(t, err, boom)
	assert.Nil(t, agent)
	assert.Nil(t, challenge)
	all, err := store.ListAgents(context.Background())
	require.NoError(t, err)
	assert.Empty(t, all, "the agent was stored without its challenge")
}

func TestCreateHonoursContext(t *testing.T) {
	store := memoryStore(t)
	r := newRegistry(t, store, registry.Options{})
	key, _ := publicJWK(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err := r.Create(ctx, registry.CreateRequest{OperationalKey: key})
	assert.ErrorIs(t, err, context.Canceled)
	all, err := store.ListAgents(context.Background())
	require.NoError(t, err)
	assert.Empty(t, all)
}

// TestCreateUsesSystemDefaults runs with no clock and no randomness
// given: the nonce and the name are random and the times are now.
func TestCreateUsesSystemDefaults(t *testing.T) {
	store := memoryStore(t)
	r, err := registry.New(store, registry.Options{Zone: "agents.example.test"})
	require.NoError(t, err)
	key, _ := publicJWK(t)
	before := time.Now()
	a, c, err := r.Create(context.Background(), registry.CreateRequest{OperationalKey: key})
	require.NoError(t, err)
	b, d, err := r.Create(context.Background(), registry.CreateRequest{OperationalKey: key})
	require.NoError(t, err)
	assert.NotEqual(t, a.FQDN, b.FQDN)
	assert.NotEqual(t, c.Nonce, d.Nonce)
	assert.Len(t, c.Nonce, 43, "32 random bytes as base64url without padding")
	assert.True(t, strings.HasSuffix(a.FQDN, ".agents.example.test"))
	assert.False(t, a.LastTransitionAt.Before(before))
	assert.WithinDuration(t, a.LastTransitionAt.Add(registry.DefaultChallengeTTL), c.ExpiresAt, 0)
}

// TestCreateAssignedNameTooLong: a zone that is a valid name on its own
// can leave no room for the assigned label. The registration fails with
// a plain error rather than ErrInvalidDomain, since the caller sent no
// domain.
func TestCreateAssignedNameTooLong(t *testing.T) {
	long := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 40) + ".test"
	r := newRegistry(t, memoryStore(t), registry.Options{Zone: long})
	key, _ := publicJWK(t)
	_, _, err := r.Create(context.Background(), registry.CreateRequest{OperationalKey: key})
	require.ErrorContains(t, err, "assigning a name")
	assert.NotErrorIs(t, err, registry.ErrInvalidDomain)
}

// TestCreateReadsRandomnessInFull gives the registry a reader that hands
// out one byte per Read, as io.Reader allows. The name and the nonce
// must still be drawn whole; a short read would leave the rest of the
// bytes zero.
func TestCreateReadsRandomnessInFull(t *testing.T) {
	r := newRegistry(t, memoryStore(t), registry.Options{Rand: iotest.OneByteReader(fixedRand(0xab))})
	key, _ := publicJWK(t)

	agent, challenge, err := r.Create(context.Background(), registry.CreateRequest{OperationalKey: key})
	require.NoError(t, err)
	assert.Equal(t, "abababababababab.agents.example.test", agent.FQDN)
	assert.Equal(t, base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0xab}, 32)), challenge.Nonce)

	// A reader that runs dry fails the registration rather than
	// shortening the nonce.
	r = newRegistry(t, memoryStore(t), registry.Options{Rand: strings.NewReader("short")})
	_, _, err = r.Create(context.Background(), registry.CreateRequest{OperationalKey: key})
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
}
