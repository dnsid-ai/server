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
	stubTLogPrefix = "https://registry.test/tlog"
	stubTLogOrigin = "registry.test/tlog"
)

// stubTLog is the log the stub registry serves under its prefix: a policy
// document naming the log key and one witness, a checkpoint over entries
// signed by the log key and cosigned by the witness, and the level-zero
// tile and entry bundle the entries make. Zero fields take the passing
// answers for the entries given; the keys are generated per stub, since
// freshness is what the checkpoint check is about.
type stubTLog struct {
	entries  [][]byte
	root     []byte    // the root the checkpoint signs; the entries' when nil
	origin   string    // the checkpoint's origin; the prefix's when empty
	cosignAt time.Time // the witness timestamp; the time of the read when zero
	otherKey bool      // the checkpoint signed by a key the policy does not name

	logKey, otherLogKey ed25519.PrivateKey
	witness             *stubCosigner
	logVKey             string
}

// keys generates the log key, a second log key and the witness key.
func (l *stubTLog) keys(t *testing.T) {
	t.Helper()
	if l.logKey != nil {
		return
	}
	var err error
	_, l.logKey, err = ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	_, l.otherLogKey, err = ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	l.logVKey, err = note.NewEd25519VerifierKey(stubTLogOrigin, l.logKey.Public().(ed25519.PublicKey))
	require.NoError(t, err)
	l.witness = newStubCosigner(t, "witness."+stubTLogOrigin)
}

// policyDocument is the tlog-policy document naming the log key and the
// witness with a quorum of that one witness.
func (l *stubTLog) policyDocument() string {
	return "log " + l.logVKey + "\nwitness self " + l.witness.vkey + "\nquorum self\n"
}

// signedCheckpoint is the checkpoint over the entries, signed by the log
// key and cosigned by the witness, with the fields' overrides applied.
func (l *stubTLog) signedCheckpoint(t *testing.T) string {
	t.Helper()
	root := l.root
	if root == nil {
		root = merkleRoot(l.entries)
	}
	cp := formatlog.Checkpoint{Origin: cmp.Or(l.origin, stubTLogOrigin), Size: uint64(len(l.entries)), Hash: root}
	key, name := l.logKey, stubTLogOrigin
	if l.otherKey {
		key = l.otherLogKey
	}
	at := l.cosignAt
	if at.IsZero() {
		at = time.Now()
	}
	signed, err := note.Sign(&note.Note{Text: string(cp.Marshal())}, newStubSigner(t, name, key), l.witness.at(at))
	require.NoError(t, err)
	return string(signed)
}

// register mounts the log's routes on the API mux. A tile the entries
// do not make is 404 and any method but GET is 405 with Allow: GET, both
// in the error shape, as a registry answers them.
func (l *stubTLog) register(t *testing.T, api *http.ServeMux, write func(http.ResponseWriter, answer)) {
	t.Helper()
	l.keys(t)
	get := func(serve func(http.ResponseWriter, *http.Request)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				w.Header().Set("Allow", http.MethodGet)
				write(w, answer{http.StatusMethodNotAllowed, `{"error":"method_not_allowed","message":"read with GET"}`})
				return
			}
			serve(w, r)
		}
	}
	text := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		write(w, answer{http.StatusOK, body})
	}
	api.HandleFunc("/tlog/dnsid-policy", get(func(w http.ResponseWriter, _ *http.Request) { text(w, l.policyDocument()) }))
	api.HandleFunc("/tlog/checkpoint", get(func(w http.ResponseWriter, _ *http.Request) { text(w, l.signedCheckpoint(t)) }))
	tile := func(body []byte) func(http.ResponseWriter, *http.Request) {
		return func(w http.ResponseWriter, r *http.Request) {
			if body == nil || r.PathValue("index") != l.tileSuffix() {
				write(w, answer{http.StatusNotFound, noDocument})
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body)
		}
	}
	api.HandleFunc("/tlog/tile/entries/{index...}", get(func(w http.ResponseWriter, r *http.Request) { tile(l.entryBundle())(w, r) }))
	api.HandleFunc("/tlog/tile/{level}/{index...}", get(func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("level") != "0" {
			write(w, answer{http.StatusNotFound, noDocument})
			return
		}
		tile(l.levelZeroTile())(w, r)
	}))
}

// tileSuffix is the N part of the one tile the entries make, fewer than
// 256 of them: 000 for a full tile and 000.p/<width> for a partial one.
// Empty when there are no entries.
func (l *stubTLog) tileSuffix() string {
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
func (l *stubTLog) entryBundle() []byte {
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
func (l *stubTLog) levelZeroTile() []byte {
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

// tlogTags selects the two log scenarios.
const tlogTags = "@log-checkpoint,@log-tiles"

// TestTLogPasses checks the passing shape of log-checkpoint and log-tiles
// for an empty log and for one with an entry: the policy document, the
// checkpoint and, with an entry, the one partial tile and entry bundle
// are fetched under the prefix the record's lr names, on the API's host.
func TestTLogPasses(t *testing.T) {
	for name, entries := range map[string][][]byte{"size zero": nil, "size one": {[]byte(`{"kind":"dnsid.lifecycle"}`)}} {
		t.Run(name, func(t *testing.T) {
			stub := &stubRegistrar{tlog: &stubTLog{entries: entries}}
			status, out := runSpec(t, specTarget(t, stub, signedRecord(t)), tlogTags)
			require.Equalf(t, 0, status, "report:\n%s", out)
			assert.Contains(t, out, "2 scenarios (2 passed)")
			assert.Contains(t, stub.hosts, "registry.test", "the log fetched where the record points")
			assert.Empty(t, stub.bodies, "the log scenarios register nothing")
		})
	}
}

// TestTLogFails gives the log one wrong answer at a time and checks the
// run fails with a detail naming the fault. A fault in the checkpoint
// fails both scenarios; a root the tiles do not reproduce fails
// log-tiles alone.
func TestTLogFails(t *testing.T) {
	noReference := stubRecord(t)
	noReference.rec.LogRef = "nonsense"
	cases := map[string]struct {
		tlog   stubTLog
		ns     *stubNameserver // nil means the signed record
		detail string
		passed int
	}{
		"signed by another key": {tlog: stubTLog{otherKey: true}, detail: "the checkpoint at " + stubTLogPrefix + "/checkpoint does not verify under the policy document"},
		"cosignature too old":   {tlog: stubTLog{cosignAt: time.Now().Add(-11 * time.Minute)}, detail: "carries a witness timestamp older than ten minutes"},
		"another origin":        {tlog: stubTLog{origin: "other.test/tlog"}, detail: `got Origin "other.test/tlog" but expected "` + stubTLogOrigin + `"`},
		"root does not match": {tlog: stubTLog{entries: [][]byte{[]byte(`{"kind":"dnsid.lifecycle"}`)}, root: merkleRoot([][]byte{[]byte("other")})},
			detail: "the tiles and entry bundles under " + stubTLogPrefix + " do not reproduce the checkpoint's root", passed: 1},
		"lr not a reference": {ns: &stubNameserver{txt: []string{noReference.signedTXT(t, fixturePrivate(t, "ed25519-a-private"))}},
			detail: `the record's lr "nonsense" is not a c2sp-tlog reference`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if tc.ns == nil {
				tc.ns = signedRecord(t)
			}
			stub := &stubRegistrar{tlog: &tc.tlog}
			status, out := runSpec(t, specTarget(t, stub, tc.ns), tlogTags)
			assert.Equalf(t, 1, status, "report:\n%s", out)
			assert.Contains(t, out, tc.detail)
			assert.Contains(t, out, tally(2, tc.passed))
		})
	}
}

// TestTLogRefusals runs the core suite's tlog-read-surface feature against
// the stub, whose log refuses as a registry does.
func TestTLogRefusals(t *testing.T) {
	status, out := runCore(t, (&stubRegistrar{}).target(t), "@tlog-not-found,@tlog-read-only")
	require.Equalf(t, 0, status, "report:\n%s", out)
	assert.Contains(t, out, "8 scenarios (8 passed)")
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
