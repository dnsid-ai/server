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

package remote_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	formatlog "github.com/transparency-dev/formats/log"
	formatproof "github.com/transparency-dev/formats/proof"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"

	shared "github.com/dnsid-ai/server/components/tlog"
	"github.com/dnsid-ai/server/components/tlog/remote"
	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/testkeys"
)

var _ registry.TransparencyLog = (*remote.Log)(nil)

const prefix = "https://registry.example.test/tlog"
const origin = "registry.example.test/tlog"

var entries = [][]byte{
	[]byte(`{"fqdn":"alice.example.test","lr":"c2sp-tlog:public:https://registry.example.test/tlog#stream","seq":0}`),
	[]byte(`{"fqdn":"alice.example.test","lr":"c2sp-tlog:public:https://registry.example.test/tlog#stream","seq":1}`),
}

// fixtureKeys converts the existing JWK fixtures to note keys without new key material.
func fixtureKeys(t *testing.T, name, logFixture, witnessFixture string) *shared.Keys {
	t.Helper()
	dir := t.TempDir()
	for _, key := range []struct{ name, fixture, file string }{
		{name, logFixture, "log.key"}, {"witness." + name, witnessFixture, "witness.key"},
	} {
		vkey, err := note.NewEd25519VerifierKey(key.name, testkeys.Public(t, key.fixture))
		require.NoError(t, err)
		verifier, err := note.NewVerifier(vkey)
		require.NoError(t, err)
		seed := base64.StdEncoding.EncodeToString(append([]byte{1}, testkeys.Private(t, key.fixture).Seed()...))
		signer := fmt.Sprintf("PRIVATE+KEY+%s+%08x+%s", key.name, verifier.KeyHash(), seed)
		require.NoError(t, os.WriteFile(filepath.Join(dir, key.file), []byte(signer), 0o600))
	}
	keys, err := shared.OpenKeys(name, filepath.Join(dir, "log.key"), filepath.Join(dir, "witness.key"), nil)
	require.NoError(t, err)
	return keys
}

func evidence(t *testing.T, keys *shared.Keys, entries [][]byte) (checkpoint []byte, proofs []string, bundle []byte) {
	t.Helper()
	hashes := []tlog.Hash{tlog.RecordHash(entries[0]), tlog.RecordHash(entries[1])}
	root := tlog.NodeHash(hashes[0], hashes[1])
	body := formatlog.Checkpoint{Origin: origin, Size: 2, Hash: root[:]}.Marshal()
	signed, err := note.Sign(&note.Note{Text: string(body)}, keys.LogSigner())
	require.NoError(t, err)
	checkpoint, err = keys.Cosign(signed)
	require.NoError(t, err)
	for i, entry := range entries {
		proof := formatproof.TLogProof{Index: uint64(i), Checkpoint: checkpoint, Hashes: [][sha256.Size]byte{hashes[1-i]}}
		proofs = append(proofs, string(proof.Marshal()))
		bundle = binary.BigEndian.AppendUint16(bundle, uint16(len(entry)))
		bundle = append(bundle, entry...)
	}
	return checkpoint, proofs, bundle
}

func open(t *testing.T, document []byte, handler http.HandlerFunc) *remote.Log {
	t.Helper()
	s := httptest.NewServer(handler)
	t.Cleanup(s.Close)
	l, err := remote.Open(prefix, "public", s.URL, document)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, l.Close(context.Background())) })
	return l
}

func accepted(proof string) map[string]string {
	hash := tlog.RecordHash(entries[0])
	return map[string]string{"id": base64.RawURLEncoding.EncodeToString(hash[:]), "outcome": "accepted", "status": "witnessed", "index": "0", "proof": proof}
}

func TestAppendPollsAndVerifies(t *testing.T) {
	keys := fixtureKeys(t, origin, "ed25519-a-private", "ed25519-c-private")
	_, proofs, _ := evidence(t, keys, entries)
	var calls atomic.Int32
	l := open(t, keys.PolicyDocument(), func(w http.ResponseWriter, r *http.Request) {
		response := accepted(proofs[0])
		switch calls.Add(1) {
		case 1:
			assert.Equal(t, "POST /submissions", r.Method+" "+r.URL.Path)
			assert.Equal(t, "application/json", r.Header.Get("Content-Type"))
			body, err := io.ReadAll(r.Body)
			assert.NoError(t, err)
			assert.Equal(t, entries[0], body)
			response["status"] = "accepted"
			response["status_url"] = "http://invalid.example/never-follow"
			w.WriteHeader(http.StatusAccepted)
		case 2:
			assert.Equal(t, "GET /submissions/"+response["id"], r.Method+" "+r.URL.Path)
			response["status"] = "included"
		default:
			assert.Equal(t, "GET /submissions/"+response["id"], r.Method+" "+r.URL.Path)
		}
		assert.NoError(t, json.NewEncoder(w).Encode(response))
	})
	index, err := l.Append(context.Background(), entries[0])
	require.NoError(t, err)
	assert.Equal(t, uint64(0), index)
	assert.Equal(t, int32(3), calls.Load())
}

func TestAppendRetriesOriginalBytes(t *testing.T) {
	keys := fixtureKeys(t, origin, "ed25519-a-private", "ed25519-c-private")
	_, proofs, _ := evidence(t, keys, entries)
	for _, lost := range []string{"response lost", "caller cancelled"} {
		t.Run(lost, func(t *testing.T) {
			var calls atomic.Int32
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			l := open(t, keys.PolicyDocument(), func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				assert.NoError(t, err)
				assert.Equal(t, entries[0], body)
				if calls.Add(1) == 1 {
					if lost == "response lost" {
						conn, _, err := w.(http.Hijacker).Hijack()
						if assert.NoError(t, err) {
							assert.NoError(t, conn.Close())
						}
					} else {
						cancel()
						<-r.Context().Done()
					}
					return
				}
				assert.NoError(t, json.NewEncoder(w).Encode(accepted(proofs[0])))
			})
			_, err := l.Append(ctx, entries[0])
			require.Error(t, err)
			if lost == "caller cancelled" {
				assert.ErrorIs(t, err, context.Canceled)
			}
			index, err := l.Append(context.Background(), entries[0])
			require.NoError(t, err)
			assert.Equal(t, uint64(0), index)
			assert.Equal(t, int32(2), calls.Load())
		})
	}
}

func TestAppendRejectsUntrustedResponses(t *testing.T) {
	keys := fixtureKeys(t, origin, "ed25519-a-private", "ed25519-c-private")
	_, proofs, _ := evidence(t, keys, entries)
	wrongLog := fixtureKeys(t, origin, "rfc8037-private", "ed25519-c-private")
	_, wrongLogProofs, _ := evidence(t, wrongLog, entries)
	wrongWitness := fixtureKeys(t, origin, "ed25519-a-private", "rfc8037-private")
	_, wrongWitnessProofs, _ := evidence(t, wrongWitness, entries)
	cases := []struct{ name, field, value string }{
		{"wrong ID", "id", "other"},
		{"unconfirmed acceptance", "outcome", "indeterminate"},
		{"unknown status", "status", "complete"},
		{"noncanonical index", "index", "00"},
		{"wrong index", "index", "1"},
		{"malformed proof", "proof", "not a proof"},
		{"other entry", "proof", proofs[1]},
		{"wrong log signature", "proof", wrongLogProofs[0]},
		{"wrong witness", "proof", wrongWitnessProofs[0]},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := open(t, keys.PolicyDocument(), func(w http.ResponseWriter, _ *http.Request) {
				response := accepted(proofs[0])
				response[tc.field] = tc.value
				assert.NoError(t, json.NewEncoder(w).Encode(response))
			})
			_, err := l.Append(context.Background(), entries[0])
			require.Error(t, err)
		})
	}
}

func TestHTTPFailures(t *testing.T) {
	keys := fixtureKeys(t, origin, "ed25519-a-private", "ed25519-c-private")
	for _, status := range []int{409, 429, 503} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			l := open(t, keys.PolicyDocument(), func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(status)
				assert.NoError(t, json.NewEncoder(w).Encode(map[string]string{"outcome": "rejected", "code": "stale_predecessor", "message": "retain the original entry"}))
			})
			_, err := l.Append(context.Background(), entries[0])
			var failure *remote.HTTPError
			require.ErrorAs(t, err, &failure)
			assert.Equal(t, status, failure.Status)
			assert.Equal(t, "stale_predecessor", failure.Code)
			assert.Equal(t, "rejected", failure.Outcome)
		})
	}
	for _, failure := range []string{"redirect", "oversized response", "malformed JSON"} {
		t.Run(failure, func(t *testing.T) {
			var calls atomic.Int32
			l := open(t, keys.PolicyDocument(), func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				switch failure {
				case "redirect":
					http.Redirect(w, r, "/must-not-follow", http.StatusTemporaryRedirect)
				case "oversized response":
					_, _ = io.WriteString(w, strings.Repeat("x", (1<<20)+1))
				default:
					_, _ = io.WriteString(w, "{")
				}
			})
			_, err := l.Append(context.Background(), entries[0])
			require.Error(t, err)
			assert.Equal(t, int32(1), calls.Load())
		})
	}
}

func TestReadbackAndBoundedLookup(t *testing.T) {
	keys := fixtureKeys(t, origin, "ed25519-a-private", "ed25519-c-private")
	checkpoint, proofs, bundle := evidence(t, keys, entries)
	for _, mode := range []string{"valid", "unarchived checkpoint", "tampered entry", "tampered tile", "malformed tile", "short bundle", "invalid checkpoint", "unpublished"} {
		t.Run(mode, func(t *testing.T) {
			var reads, tiles, proven atomic.Int32
			l := open(t, keys.PolicyDocument(), func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/checkpoint":
					switch mode {
					case "unpublished":
						http.NotFound(w, r)
					case "invalid checkpoint":
						_, _ = w.Write([]byte("invalid checkpoint"))
					default:
						_, _ = w.Write(checkpoint)
					}
				case "/tile/entries/000.p/2":
					reads.Add(1)
					data := bytes.Clone(bundle)
					switch mode {
					case "tampered entry":
						data[len(data)-2] = '2'
					case "short bundle":
						data = data[:len(entries[0])+2]
					}
					_, _ = w.Write(data)
				case "/tile/0/000.p/2":
					tiles.Add(1)
					left, right := tlog.RecordHash(entries[0]), tlog.RecordHash(entries[1])
					data := append(bytes.Clone(left[:]), right[:]...)
					switch mode {
					case "tampered tile":
						data[0] ^= 1
					case "malformed tile":
						data = data[:len(data)-1]
					}
					_, _ = w.Write(data)
				case "/proof":
					proven.Add(1)
					if mode == "unarchived checkpoint" {
						w.WriteHeader(http.StatusNotFound)
						_, _ = io.WriteString(w, `{"code":"checkpoint_not_found","message":"No checkpoint is archived at this size."}`)
						return
					}
					assert.Equal(t, "1", r.URL.Query().Get("index"))
					assert.Equal(t, "2", r.URL.Query().Get("size"))
					_, _ = io.WriteString(w, proofs[1])
				default:
					t.Errorf("unexpected request %s", r.URL)
					http.NotFound(w, r)
				}
			})
			ctx := context.Background()
			entry, err := l.Find(ctx, "", 1, 1)
			switch mode {
			case "valid", "unarchived checkpoint":
				require.NoError(t, err)
				assert.Equal(t, []remote.Entry{{Index: 1, Entry: entries[1]}}, entry)
				found, err := l.Find(ctx, "ALICE.example.test", 1, 0)
				require.NoError(t, err)
				require.Len(t, found, 1)
				assert.Equal(t, uint64(1), found[0].Index)
				assert.Equal(t, entries[1], found[0].Entry)
				assert.Equal(t, int32(2), reads.Load())
				assert.Equal(t, int32(2), tiles.Load())
				assert.Zero(t, proven.Load(), "reads do not depend on the checkpoint archive")
				entry, err = l.Find(ctx, "", 2, 1)
				require.NoError(t, err)
				assert.Empty(t, entry, "the checkpoint does not cover index 2")
			case "unpublished":
				require.NoError(t, err)
				assert.Empty(t, entry)
				size, err := l.Size(ctx)
				require.NoError(t, err)
				assert.Zero(t, size)
			default:
				require.Error(t, err)
				_, err := l.Find(ctx, "alice.example.test", 1, 0)
				require.Error(t, err)
			}
		})
	}
}

func TestFindLimitsAndUnfilteredReads(t *testing.T) {
	keys := fixtureKeys(t, origin, "ed25519-a-private", "ed25519-c-private")
	records := [][]byte{[]byte("not JSON"), entries[1]}
	checkpoint, _, bundle := evidence(t, keys, records)
	for _, tc := range []struct {
		name, fqdn  string
		from, limit uint64
		want        []remote.Entry
	}{
		{"raw entry at index", "", 0, 1, []remote.Entry{{Index: 0, Entry: records[0]}}},
		{"inclusive start", "", 1, 1, []remote.Entry{{Index: 1, Entry: records[1]}}},
		{"unlimited", "", 0, 0, []remote.Entry{{Index: 0, Entry: records[0]}, {Index: 1, Entry: records[1]}}},
		{"limit exceeds matches", "", 0, 3, []remote.Entry{{Index: 0, Entry: records[0]}, {Index: 1, Entry: records[1]}}},
		{"limit counts matches", "ALICE.example.test", 0, 1, []remote.Entry{{Index: 1, Entry: records[1]}}},
		{"missing index", "", 2, 1, nil},
		{"past the end", "", 3, 1, nil},
		{"no matches", "bob.example.test", 0, 1, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var tiles atomic.Int32
			l := open(t, keys.PolicyDocument(), func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/checkpoint":
					_, _ = w.Write(checkpoint)
				case "/tile/entries/000.p/2":
					_, _ = w.Write(bundle)
				case "/tile/0/000.p/2":
					tiles.Add(1)
					left, right := tlog.RecordHash(records[0]), tlog.RecordHash(records[1])
					_, _ = w.Write(append(bytes.Clone(left[:]), right[:]...))
				default:
					t.Errorf("unexpected request %s", r.URL)
					http.NotFound(w, r)
				}
			})
			found, err := l.Find(t.Context(), tc.fqdn, tc.from, tc.limit)
			require.NoError(t, err)
			assert.Equal(t, tc.want, found)
			assert.Equal(t, int32(len(tc.want)), tiles.Load(), "only returned entries need inclusion proofs")
		})
	}
}

func TestFindCancellation(t *testing.T) {
	keys := fixtureKeys(t, origin, "ed25519-a-private", "ed25519-c-private")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	l := open(t, keys.PolicyDocument(), func(_ http.ResponseWriter, r *http.Request) {
		cancel()
		<-r.Context().Done()
	})
	_, err := l.Find(ctx, "", 0, 1)
	assert.ErrorIs(t, err, context.Canceled)
}

func TestOpenRejectsUnsafeConfiguration(t *testing.T) {
	keys := fixtureKeys(t, origin, "ed25519-a-private", "ed25519-c-private")
	for _, endpoint := range []string{"relative", "ftp://host", "http://user:pass@host", "http://host?query", "http://host#fragment"} {
		_, err := remote.Open(prefix, "public", endpoint, keys.PolicyDocument())
		assert.Error(t, err, endpoint)
	}
	_, err := remote.Open(prefix, "public", "http://host", []byte("invalid policy"))
	assert.Error(t, err)
	other := fixtureKeys(t, "other.example.test/log", "ed25519-a-private", "ed25519-c-private")
	_, err = remote.Open(prefix, "public", "http://host", other.PolicyDocument())
	assert.Error(t, err)
}
