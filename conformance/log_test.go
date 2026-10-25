package conformance_test

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	formatlog "github.com/transparency-dev/formats/log"
	formatnote "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"

	"github.com/dnsid-ai/server/conformance"
)

// The stub's log: its prefix as the record's lr names it, under the
// API's host, and the origin that prefix derives.
const (
	stubLogPrefix = "https://registry.test/log"
	stubLogOrigin = "registry.test/log"
)

// stubLog is the log the stub registry serves under its prefix: a policy
// document naming the log key and one witness, a checkpoint over entries
// signed by the log key and cosigned by the witness, and the level-zero
// tile and entry bundle the entries make. Zero fields take the passing
// answers for the entries given; the keys are generated per stub, since
// freshness is what the checkpoint check is about.
type stubLog struct {
	entries    [][]byte
	root       []byte    // the root the checkpoint signs; the entries' when nil
	origin     string    // the checkpoint's origin; the prefix's when empty
	cosignAt   time.Time // the witness timestamp; the time of the read when zero
	noCosign   bool      // no witness cosignature
	otherKey   bool      // the checkpoint signed by a key the policy does not name
	policy     answer    // the policy document, built when zero
	checkpoint answer    // the checkpoint, built when zero
	tiles      answer    // every tile and entry bundle, built when zero

	logKey, otherLogKey ed25519.PrivateKey
	witness             *stubCosigner
	logVKey             string
}

// keys generates the log key, a second log key and the witness key.
func (l *stubLog) keys(t *testing.T) {
	t.Helper()
	if l.logKey != nil {
		return
	}
	var err error
	_, l.logKey, err = ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	_, l.otherLogKey, err = ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	l.logVKey, err = note.NewEd25519VerifierKey(stubLogOrigin, l.logKey.Public().(ed25519.PublicKey))
	require.NoError(t, err)
	l.witness = newStubCosigner(t, "witness."+stubLogOrigin)
}

// policyDocument is the tlog-policy document naming the log key and the
// witness with a quorum of that one witness.
func (l *stubLog) policyDocument() string {
	return "log " + l.logVKey + "\nwitness self " + l.witness.vkey + "\nquorum self\n"
}

// signedCheckpoint is the checkpoint over the entries, signed by the log
// key and cosigned by the witness, with the fields' overrides applied.
func (l *stubLog) signedCheckpoint(t *testing.T) string {
	t.Helper()
	root := l.root
	if root == nil {
		root = merkleRoot(l.entries)
	}
	cp := formatlog.Checkpoint{Origin: cmp.Or(l.origin, stubLogOrigin), Size: uint64(len(l.entries)), Hash: root}
	key, name := l.logKey, stubLogOrigin
	if l.otherKey {
		key = l.otherLogKey
	}
	signers := []note.Signer{newStubSigner(t, name, key)}
	if !l.noCosign {
		at := l.cosignAt
		if at.IsZero() {
			at = time.Now()
		}
		signers = append(signers, l.witness.at(at))
	}
	signed, err := note.Sign(&note.Note{Text: string(cp.Marshal())}, signers...)
	require.NoError(t, err)
	return string(signed)
}

// register mounts the log's routes on the API mux. A tile the entries
// do not make is 404 in the error shape, as a registry answers it.
func (l *stubLog) register(t *testing.T, api *http.ServeMux, write func(http.ResponseWriter, answer)) {
	t.Helper()
	l.keys(t)
	text := func(w http.ResponseWriter, a answer) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		write(w, a)
	}
	api.HandleFunc("GET /log/dnsid-policy", func(w http.ResponseWriter, _ *http.Request) {
		if l.policy.status != 0 {
			text(w, l.policy)
			return
		}
		text(w, answer{http.StatusOK, l.policyDocument()})
	})
	api.HandleFunc("GET /log/checkpoint", func(w http.ResponseWriter, _ *http.Request) {
		if l.checkpoint.status != 0 {
			text(w, l.checkpoint)
			return
		}
		text(w, answer{http.StatusOK, l.signedCheckpoint(t)})
	})
	serve := func(w http.ResponseWriter, r *http.Request, body []byte) {
		if l.tiles.status != 0 {
			write(w, l.tiles)
			return
		}
		if body == nil || r.PathValue("index") != l.tileSuffix() {
			write(w, answer{http.StatusNotFound, noDocument})
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}
	api.HandleFunc("GET /log/tile/entries/{index...}", func(w http.ResponseWriter, r *http.Request) {
		serve(w, r, l.entryBundle())
	})
	api.HandleFunc("GET /log/tile/{level}/{index...}", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("level") != "0" {
			write(w, answer{http.StatusNotFound, noDocument})
			return
		}
		serve(w, r, l.levelZeroTile())
	})
}

// tileSuffix is the N part of the one tile the entries make, fewer than
// 256 of them: 000 for a full tile and 000.p/<width> for a partial one.
// Empty when there are no entries.
func (l *stubLog) tileSuffix() string {
	switch n := len(l.entries); {
	case n == 0:
		return ""
	case n < 256:
		return "000.p/" + strconv.Itoa(n)
	default:
		return "000"
	}
}

// entryBundle is the entries as an entry bundle: each as a big-endian
// 16-bit length and the bytes. Nil when there are none.
func (l *stubLog) entryBundle() []byte {
	if len(l.entries) == 0 {
		return nil
	}
	var out []byte
	for _, e := range l.entries {
		out = binary.BigEndian.AppendUint16(out, uint16(len(e)))
		out = append(out, e...)
	}
	return out
}

// levelZeroTile is the entries' leaf hashes in order. Nil when there are
// none.
func (l *stubLog) levelZeroTile() []byte {
	if len(l.entries) == 0 {
		return nil
	}
	var out []byte
	for _, e := range l.entries {
		h := tlog.RecordHash(e)
		out = append(out, h[:]...)
	}
	return out
}

// merkleRoot is the RFC 6962 root of the entries: the hash of nothing
// for an empty tree, the leaf hash for one entry, and otherwise the node
// over the largest power-of-two prefix and the rest.
func merkleRoot(entries [][]byte) []byte {
	switch n := len(entries); n {
	case 0:
		sum := sha256.Sum256(nil)
		return sum[:]
	case 1:
		h := tlog.RecordHash(entries[0])
		return h[:]
	default:
		k := 1
		for k*2 < n {
			k *= 2
		}
		var left, right tlog.Hash
		copy(left[:], merkleRoot(entries[:k]))
		copy(right[:], merkleRoot(entries[k:]))
		h := tlog.NodeHash(left, right)
		return h[:]
	}
}

// stubSigner signs a note with an Ed25519 key under a name, as a log key
// does.
type stubSigner struct {
	name string
	hash uint32
	key  ed25519.PrivateKey
}

func newStubSigner(t *testing.T, name string, key ed25519.PrivateKey) *stubSigner {
	t.Helper()
	vkey, err := note.NewEd25519VerifierKey(name, key.Public().(ed25519.PublicKey))
	require.NoError(t, err)
	verifier, err := note.NewVerifier(vkey)
	require.NoError(t, err)
	return &stubSigner{name: name, hash: verifier.KeyHash(), key: key}
}

func (s *stubSigner) Name() string                    { return s.name }
func (s *stubSigner) KeyHash() uint32                 { return s.hash }
func (s *stubSigner) Sign(msg []byte) ([]byte, error) { return ed25519.Sign(s.key, msg), nil }

// stubCosigner signs a checkpoint as a cosignature/v1 witness at a time
// the test chooses. Its name and key hash are the ones the formats
// library's verifier for the same key uses, so what it signs is what a
// policy built from vkey checks.
type stubCosigner struct {
	name string
	hash uint32
	key  ed25519.PrivateKey
	vkey string
	now  time.Time
}

func newStubCosigner(t *testing.T, name string) *stubCosigner {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	vkey, err := note.NewEd25519VerifierKey(name, key.Public().(ed25519.PublicKey))
	require.NoError(t, err)
	cosigKey, err := formatnote.VKeyToCosignatureV1(vkey)
	require.NoError(t, err)
	verifier, err := formatnote.NewVerifierForCosignatureV1(cosigKey)
	require.NoError(t, err)
	return &stubCosigner{name: verifier.Name(), hash: verifier.KeyHash(), key: key, vkey: cosigKey}
}

// at is the cosigner signing with the given timestamp.
func (c *stubCosigner) at(now time.Time) *stubCosigner {
	copied := *c
	copied.now = now
	return &copied
}

func (c *stubCosigner) Name() string    { return c.name }
func (c *stubCosigner) KeyHash() uint32 { return c.hash }

func (c *stubCosigner) Sign(msg []byte) ([]byte, error) {
	ts := uint64(c.now.Unix())
	signed := fmt.Appendf(nil, "cosignature/v1\ntime %d\n%s", ts, msg)
	sig := binary.BigEndian.AppendUint64(make([]byte, 0, 8+ed25519.SignatureSize), ts)
	return append(sig, ed25519.Sign(c.key, signed)...), nil
}

// logTags selects the two log scenarios.
const logTags = "@log-checkpoint,@log-tiles"

// TestLogPasses checks the passing shape of log-checkpoint and log-tiles
// for an empty log and for one with an entry: the policy document, the
// checkpoint and, with an entry, the one partial tile and entry bundle
// are fetched under the prefix the record's lr names, on the API's host.
func TestLogPasses(t *testing.T) {
	for name, entries := range map[string][][]byte{"size zero": nil, "size one": {[]byte(`{"kind":"dnsid.lifecycle"}`)}} {
		t.Run(name, func(t *testing.T) {
			stub := &stubRegistrar{log: &stubLog{entries: entries}}
			status, out := runSpec(t, specTarget(t, stub, signedRecord(t)), logTags)
			require.Equalf(t, 0, status, "report:\n%s", out)
			assert.Contains(t, out, "2 scenarios (2 passed)")
			assert.Contains(t, stub.hosts, "registry.test", "the log fetched where the record points")
			assert.Empty(t, stub.bodies, "the log scenarios register nothing")
		})
	}
}

// TestLogFails gives the log one wrong answer at a time and checks the
// run fails with a detail naming the fault. A fault in the checkpoint
// fails both scenarios; a fault in the tiles fails log-tiles alone.
func TestLogFails(t *testing.T) {
	entry := [][]byte{[]byte(`{"kind":"dnsid.lifecycle"}`)}
	noMethod := stubRecord(t)
	noMethod.rec.LogRef = "nonsense"
	cases := map[string]struct {
		log    stubLog
		ns     *stubNameserver // nil means the signed record
		detail string
		passed int
	}{
		"policy document missing":     {log: stubLog{policy: answer{http.StatusNotFound, noDocument}}, detail: "GET " + stubLogPrefix + "/dnsid-policy returned HTTP 404 not_found: no such document on this host, want 200"},
		"policy document unparseable": {log: stubLog{policy: answer{http.StatusOK, "nonsense\n"}}, detail: "GET " + stubLogPrefix + "/dnsid-policy returned a policy document that does not parse"},
		"checkpoint missing":          {log: stubLog{checkpoint: answer{http.StatusNotFound, noDocument}}, detail: "GET " + stubLogPrefix + "/checkpoint returned HTTP 404 not_found: no such document on this host, want 200"},
		"signed by another key":       {log: stubLog{otherKey: true}, detail: "the checkpoint at " + stubLogPrefix + "/checkpoint does not verify under the policy document"},
		"no cosignature":              {log: stubLog{noCosign: true}, detail: "carries 0 witness cosignatures the policy accepts, want 1 for its quorum"},
		"cosignature too old":         {log: stubLog{cosignAt: time.Now().Add(-11 * time.Minute)}, detail: "carries a witness timestamp older than ten minutes"},
		"cosignature in the future":   {log: stubLog{cosignAt: time.Now().Add(time.Hour)}, detail: "carries a witness timestamp in the future"},
		"another origin":              {log: stubLog{origin: "other.test/log"}, detail: `does not verify under the policy document: got Origin "other.test/log" but expected "` + stubLogOrigin + `"`},
		"tile missing":                {log: stubLog{entries: entry, tiles: answer{http.StatusNotFound, noDocument}}, detail: "GET " + stubLogPrefix + "/tile/entries/000.p/1 returned HTTP 404, want 200", passed: 1},
		"root does not match":         {log: stubLog{entries: entry, root: merkleRoot([][]byte{[]byte("other")})}, detail: "the tiles and entry bundles under " + stubLogPrefix + " do not reproduce the checkpoint's root: dnsid: complete c2sp-tlog scan does not match checkpoint root", passed: 1},
		"lr names no method":          {ns: &stubNameserver{txt: []string{noMethod.signedTXT(t, fixturePrivate(t, "ed25519-a-private"))}}, detail: `the record's lr "nonsense" names no log method`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if tc.ns == nil {
				tc.ns = signedRecord(t)
			}
			stub := &stubRegistrar{log: &tc.log}
			status, out := runSpec(t, specTarget(t, stub, tc.ns), logTags)
			assert.Equalf(t, 1, status, "report:\n%s", out)
			assert.Contains(t, out, tc.detail)
			assert.Contains(t, out, tally(2, tc.passed))
		})
	}
}

// TestRoundTripperModes checks the transport a client of dnsid-go's
// reads through, in both of Fetch's modes: with a resolver and no base
// URL the host is resolved through the resolver and dialled; with a
// base URL the request goes there with the URL's host in the Host
// header, and the resolver is not asked.
func TestRoundTripperModes(t *testing.T) {
	stub := specStub(t, &stubRegistrar{})
	withBase := stub.target(t)
	ns := &stubNameserver{hosts: []string{stubFQDN}}
	resolver := ns.serve(t)
	_, port, err := net.SplitHostPort(strings.TrimPrefix(withBase.BaseURL, "http://"))
	require.NoError(t, err)
	get := func(t *testing.T, target conformance.Target, rawURL string) (*http.Response, error) {
		t.Helper()
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, rawURL, nil)
		require.NoError(t, err)
		return target.RoundTripper().RoundTrip(req)
	}

	t.Run("resolver alone", func(t *testing.T) {
		resp, err := get(t, conformance.Target{Resolver: resolver}, "http://"+stubFQDN+":"+port+jwksPath)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Contains(t, ns.queries(), "A "+stubFQDN+".", "the host was resolved through the resolver")
		assert.Equal(t, stubFQDN+":"+port, stub.gotHost, "the request carried the URL's host")
	})
	t.Run("base URL and resolver", func(t *testing.T) {
		before := len(ns.queries())
		resp, err := get(t, conformance.Target{BaseURL: withBase.BaseURL, Resolver: resolver}, jwksURL)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, stubFQDN, stub.gotHost, "the URL's host went in the Host header")
		assert.Len(t, ns.queries(), before, "the resolver was not asked")
	})
	t.Run("base URL alone", func(t *testing.T) {
		resp, err := get(t, conformance.Target{BaseURL: withBase.BaseURL}, jwksURL)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, stubFQDN, stub.gotHost)
	})
	t.Run("neither", func(t *testing.T) {
		_, err := get(t, conformance.Target{}, jwksURL) //nolint:bodyclose // no response
		assert.ErrorContains(t, err, "--base-url")
	})
}
