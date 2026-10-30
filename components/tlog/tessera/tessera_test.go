package tessera_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	formatlog "github.com/transparency-dev/formats/log"
	formatnote "github.com/transparency-dev/formats/note"
	formatproof "github.com/transparency-dev/formats/proof"
	"github.com/transparency-dev/tessera/client"
	"golang.org/x/mod/sumdb/note"
	sumdbtlog "golang.org/x/mod/sumdb/tlog"

	"github.com/dnsid-ai/server/components/tlog"
	"github.com/dnsid-ai/server/components/tlog/tessera"
	"github.com/dnsid-ai/server/registry"
)

// A tessera.Log is the transparency log the registry consumes.
var _ registry.TransparencyLog = (*tessera.Log)(nil)

const (
	prefix = "https://registry.example.test/tlog"
	origin = "registry.example.test/tlog"
)

// sdkCheckpointMaxAge is the freshness rule dnsid-go's environment-
// configured verifier applies: this is what a checkpoint must pass.
const sdkCheckpointMaxAge = 10 * time.Minute

// fixedNow is the clock the tests open logs with, so a cosignature's
// timestamp can be checked exactly.
var fixedNow = time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC)

// open opens a log in dir with the keys at the given files, or in memory
// when they are empty, on the fixed clock.
func open(t *testing.T, dir, keyFile, witnessFile string) *tessera.Log {
	t.Helper()
	l, err := tessera.Open(context.Background(), tessera.Options{
		Dir: dir, Prefix: prefix, Scope: "public",
		LogKeyFile: keyFile, WitnessKeyFile: witnessFile,
		Now: func() time.Time { return fixedNow },
	})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, l.Close(context.Background())) })
	return l
}

// verifierPolicy is the policy a relying party builds from the log's
// document, with the SDK's freshness rule and the clock at now.
func verifierPolicy(t *testing.T, l *tessera.Log, now time.Time) c2sptlog.Policy {
	t.Helper()
	policy, err := c2sptlog.ParsePolicy(l.PolicyDocument())
	require.NoError(t, err)
	policy.MaxCheckpointAge = sdkCheckpointMaxAge
	policy.Now = func() time.Time { return now }
	return policy
}

// parseCheckpoint opens cp against the log key and the witness key and
// returns the parsed checkpoint and the note with its two signatures.
func parseCheckpoint(t *testing.T, l *tessera.Log, cp []byte) (*formatlog.Checkpoint, *note.Note) {
	t.Helper()
	logVerifier, err := note.NewVerifier(l.LogKey())
	require.NoError(t, err)
	witnessVerifier, err := formatnote.NewVerifierForCosignatureV1(l.WitnessKey())
	require.NoError(t, err)
	parsed, _, n, err := formatlog.ParseCheckpoint(cp, origin, logVerifier, witnessVerifier)
	require.NoError(t, err)
	return parsed, n
}

// inclusionProof builds the tlog-proof for the entry at index from the
// log's own tiles and the cosigned checkpoint, as a client would.
func inclusionProof(t *testing.T, l *tessera.Log, index uint64, cp []byte) []byte {
	t.Helper()
	parsed, _ := parseCheckpoint(t, l, cp)
	builder, err := client.NewProofBuilder(context.Background(), parsed.Size, l.ReadTile)
	require.NoError(t, err)
	hashes, err := builder.InclusionProof(context.Background(), index)
	require.NoError(t, err)
	proof := formatproof.TLogProof{Index: index, Checkpoint: cp}
	for _, h := range hashes {
		var fixed [sha256.Size]byte
		copy(fixed[:], h)
		proof.Hashes = append(proof.Hashes, fixed)
	}
	return proof.Marshal()
}

// TestCheckpointVerifies is the done-when check of step 5.1: a
// checkpoint the log hands out, and an inclusion proof for an entry
// appended to it, pass the policy a relying party builds from the log's
// own document with the SDK's ten-minute freshness rule.
func TestCheckpointVerifies(t *testing.T) {
	l := open(t, t.TempDir(), "", "")
	assert.Equal(t, origin, l.Origin())
	assert.Equal(t, prefix, l.Prefix())
	assert.Equal(t, "public", l.Scope())

	cp, err := l.Checkpoint(context.Background())
	require.NoError(t, err)
	parsed, n := parseCheckpoint(t, l, cp)
	assert.Equal(t, uint64(0), parsed.Size)
	assert.Equal(t, origin, parsed.Origin)
	require.Len(t, n.Sigs, 2, "the log signature and the witness cosignature")
	assert.Equal(t, origin, n.Sigs[0].Name)
	assert.Equal(t, "witness."+origin, n.Sigs[1].Name)
	stamp, err := formatnote.CoSigV1Timestamp(n.Sigs[1])
	require.NoError(t, err)
	assert.True(t, stamp.Equal(fixedNow), "the cosignature carries the clock's time, got %s", stamp)

	policy := verifierPolicy(t, l, fixedNow.Add(time.Minute))
	assert.Equal(t, 1, policy.WitnessQuorum)

	entry := []byte("entry one")
	index := appendEntry(t, l, entry)
	assert.Equal(t, uint64(0), index)
	cp, err = l.Checkpoint(context.Background())
	require.NoError(t, err)
	parsed, _ = parseCheckpoint(t, l, cp)
	assert.Equal(t, uint64(1), parsed.Size)

	ref := c2sptlog.Reference{Scope: l.Scope(), LogPrefix: l.Prefix(), StreamID: "stream"}
	proof := inclusionProof(t, l, index, cp)
	verified, err := policy.VerifyProof(ref, entry, proof)
	require.NoError(t, err)
	assert.Equal(t, index, verified.Index)
	assert.True(t, verified.CheckpointWitnessTime.Equal(fixedNow))

	t.Run("stale after the SDK's window", func(t *testing.T) {
		later := verifierPolicy(t, l, fixedNow.Add(11*time.Minute))
		_, err := later.VerifyProof(ref, entry, proof)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "stale")
	})

	t.Run("another entry is not in the proof", func(t *testing.T) {
		_, err := policy.VerifyProof(ref, []byte("entry two"), proof)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "inclusion proof")
	})
}

func TestPolicyDocument(t *testing.T) {
	l := open(t, t.TempDir(), "", "")
	doc := string(l.PolicyDocument())
	assert.Equal(t, "log "+l.LogKey()+"\nwitness self "+l.WitnessKey()+"\nquorum self\n", doc)
	policy, err := c2sptlog.ParsePolicy([]byte(doc))
	require.NoError(t, err)
	assert.Equal(t, origin, policy.LogVerifier.Name())
	require.Len(t, policy.WitnessVerifiers, 1)
	assert.Equal(t, "witness."+origin, policy.WitnessVerifiers[0].Name())
}

func TestKeysSurviveReopen(t *testing.T) {
	data := t.TempDir()
	dir, keyFile, witnessFile := filepath.Join(data, "log"), filepath.Join(data, "log.key"), filepath.Join(data, "log-witness.key")

	first := open(t, dir, keyFile, witnessFile)
	appendEntry(t, first, []byte("entry"))
	logKey, witnessKey := first.LogKey(), first.WitnessKey()
	require.NoError(t, first.Close(context.Background()))

	for _, path := range []string{keyFile, witnessFile} {
		info, err := os.Stat(path)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), path)
	}

	second, err := tessera.Open(context.Background(), tessera.Options{Dir: dir, Prefix: prefix, Scope: "public", LogKeyFile: keyFile, WitnessKeyFile: witnessFile})
	require.NoError(t, err)
	defer second.Close(context.Background())
	assert.Equal(t, logKey, second.LogKey())
	assert.Equal(t, witnessKey, second.WitnessKey())
	cp, err := second.Checkpoint(context.Background())
	require.NoError(t, err)
	parsed, _ := parseCheckpoint(t, second, cp)
	assert.Equal(t, uint64(1), parsed.Size, "the entries survive a reopen")
}

func TestMemoryKeysAreFresh(t *testing.T) {
	first := open(t, t.TempDir(), "", "")
	second := open(t, t.TempDir(), "", "")
	assert.NotEqual(t, first.LogKey(), second.LogKey())
	assert.NotEqual(t, first.WitnessKey(), second.WitnessKey())
}

func TestRefusesKeyForAnotherOrigin(t *testing.T) {
	data := t.TempDir()
	skey, _, err := note.GenerateKey(rand.Reader, "other.example.test/tlog")
	require.NoError(t, err)
	keyFile := filepath.Join(data, "log.key")
	require.NoError(t, os.WriteFile(keyFile, []byte(skey+"\n"), 0o600))

	_, err = tessera.Open(context.Background(), tessera.Options{Dir: filepath.Join(data, "log"), Prefix: prefix, Scope: "public", LogKeyFile: keyFile, WitnessKeyFile: filepath.Join(data, "log-witness.key")})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "other.example.test/tlog")
	assert.Contains(t, err.Error(), origin)
	assert.Contains(t, err.Error(), keyFile)
}

func TestRefusesFileThatIsNotAKey(t *testing.T) {
	data := t.TempDir()
	for _, name := range []string{"log.key", "log-witness.key"} {
		t.Run(name, func(t *testing.T) {
			keyFile := filepath.Join(data, name)
			require.NoError(t, os.WriteFile(keyFile, []byte("not a key\n"), 0o600))
			opts := tessera.Options{Dir: filepath.Join(t.TempDir(), "log"), Prefix: prefix, Scope: "public", LogKeyFile: filepath.Join(t.TempDir(), "log.key"), WitnessKeyFile: filepath.Join(t.TempDir(), "log-witness.key")}
			if name == "log.key" {
				opts.LogKeyFile = keyFile
			} else {
				opts.WitnessKeyFile = keyFile
			}
			_, err := tessera.Open(context.Background(), opts)
			require.Error(t, err)
			assert.Contains(t, err.Error(), keyFile)
			raw, err := os.ReadFile(keyFile)
			require.NoError(t, err)
			assert.Equal(t, "not a key\n", string(raw), "the file is untouched")
		})
	}
}

func TestRefusesBadPrefixOrScope(t *testing.T) {
	tests := []struct {
		name, prefix, scope string
	}{
		{"trailing slash", "https://registry.example.test/tlog/", "public"},
		{"upper-case host", "https://Registry.example.test/tlog", "public"},
		{"http under public", "http://registry.example.test/tlog", "public"},
		{"default port", "https://registry.example.test:443/tlog", "public"},
		{"query", "https://registry.example.test/tlog?x", "public"},
		{"relative", "log", "public"},
		{"unknown scope", prefix, "staging"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := tessera.Open(context.Background(), tessera.Options{Dir: t.TempDir(), Prefix: tt.prefix, Scope: tt.scope})
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.prefix)
		})
	}

	t.Run("no scope means public", func(t *testing.T) {
		l, err := tessera.Open(context.Background(), tessera.Options{Dir: t.TempDir(), Prefix: prefix})
		require.NoError(t, err)
		defer l.Close(context.Background())
		assert.Equal(t, tlog.DefaultScope, l.Scope())
		_, err = tessera.Open(context.Background(), tessera.Options{Dir: t.TempDir(), Prefix: "http://registry.example.test/tlog"})
		require.Error(t, err, "and so refuses http")
	})

	t.Run("http is accepted under a private scope", func(t *testing.T) {
		l, err := tessera.Open(context.Background(), tessera.Options{Dir: t.TempDir(), Prefix: "http://127.0.0.1:8080/tlog", Scope: "private-lab"})
		require.NoError(t, err)
		defer l.Close(context.Background())
		assert.Equal(t, "127.0.0.1:8080/tlog", l.Origin())
	})
}

// appendEntry queues entry and awaits a checkpoint covering it, as the
// registry's log writer does.
func appendEntry(t *testing.T, l *tessera.Log, entry []byte) uint64 {
	t.Helper()
	index, err := l.Queue(context.Background(), entry)
	require.NoError(t, err)
	require.NoError(t, l.Await(context.Background(), index))
	return index
}

func TestQueueRefusesEmptyEntry(t *testing.T) {
	l := open(t, t.TempDir(), "", "")
	_, err := l.Queue(context.Background(), nil)
	require.Error(t, err)
}

// TestQueueThenAwait: a queued entry has its index and is below Size
// before Await, and Await returns once the checkpoint covers it; Await
// for an index the log never reaches returns when its context ends.
func TestQueueThenAwait(t *testing.T) {
	ctx := context.Background()
	l := open(t, t.TempDir(), "", "")
	indices := make([]uint64, 3)
	var wg sync.WaitGroup
	for i := range indices {
		wg.Go(func() {
			var err error
			indices[i], err = l.Queue(ctx, fmt.Appendf(nil, "entry %d", i))
			assert.NoError(t, err)
		})
	}
	wg.Wait()
	assert.ElementsMatch(t, []uint64{0, 1, 2}, indices)
	size, err := l.Size(ctx)
	require.NoError(t, err)
	assert.Equal(t, uint64(3), size, "a queued entry is below Size")

	require.NoError(t, l.Await(ctx, 2))
	cp, err := l.Checkpoint(ctx)
	require.NoError(t, err)
	parsed, _ := parseCheckpoint(t, l, cp)
	assert.Equal(t, uint64(3), parsed.Size)

	short, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	assert.ErrorIs(t, l.Await(short, 3), context.DeadlineExceeded)
}

// TestReadsTilesAndBundles checks the two reads the server's read
// surface delegates to tessera: after one append, the partial level-zero
// tile is the entry's leaf hash and the partial entry bundle is the
// entry behind its length; a tile the log has not written is
// os.ErrNotExist.
func TestReadsTilesAndBundles(t *testing.T) {
	l := open(t, t.TempDir(), "", "")
	entry := []byte(`{"kind":"dnsid.lifecycle"}`)
	index := appendEntry(t, l, entry)
	require.Equal(t, uint64(0), index)

	tile, err := l.ReadTile(context.Background(), 0, 0, 1)
	require.NoError(t, err)
	leaf := sumdbtlog.RecordHash(entry)
	assert.Equal(t, leaf[:], tile)

	bundle, err := l.ReadEntryBundle(context.Background(), 0, 1)
	require.NoError(t, err)
	assert.Equal(t, append([]byte{0, byte(len(entry))}, entry...), bundle)

	_, err = l.ReadTile(context.Background(), 0, 0, 0)
	assert.ErrorIs(t, err, os.ErrNotExist, "no full tile yet")
	_, err = l.ReadTile(context.Background(), 1, 0, 0)
	assert.ErrorIs(t, err, os.ErrNotExist)
	_, err = l.ReadEntryBundle(context.Background(), 1, 0)
	assert.ErrorIs(t, err, os.ErrNotExist)
}

// TestSizeAndFind: Size counts every entry appended, and Find answers an
// agent's entries at or after from with their indexes and exact bytes,
// before and after a reopen.
func TestSizeAndFind(t *testing.T) {
	ctx := context.Background()
	data := t.TempDir()
	dir, keyFile, witnessFile := filepath.Join(data, "log"), filepath.Join(data, "log.key"), filepath.Join(data, "log-witness.key")
	l := open(t, dir, keyFile, witnessFile)

	size, err := l.Size(ctx)
	require.NoError(t, err)
	assert.Equal(t, uint64(0), size, "an empty log")
	found, err := l.Find(ctx, "alice.example.test", 0)
	require.NoError(t, err)
	assert.Empty(t, found, "nothing is in an empty log")

	alice0 := []byte(`{"fqdn":"alice.example.test","n":0}`)
	bob := []byte(`{"fqdn":"bob.example.test","n":1}`)
	alice2 := []byte(`{"fqdn":"alice.example.test","n":2}`)
	for _, entry := range [][]byte{alice0, bob, []byte("not JSON"), alice2} {
		appendEntry(t, l, entry)
	}
	check := func(t *testing.T, l *tessera.Log) {
		t.Helper()
		size, err := l.Size(ctx)
		require.NoError(t, err)
		assert.Equal(t, uint64(4), size)

		found, err := l.Find(ctx, "alice.example.test", 0)
		require.NoError(t, err)
		assert.Equal(t, []tessera.Entry{{Index: 0, Entry: alice0}, {Index: 3, Entry: alice2}}, found, "the agent's entries in log order, another agent's excluded")
		found, err = l.Find(ctx, "Alice.Example.Test", 0)
		require.NoError(t, err)
		assert.Len(t, found, 2, "the name is compared without case")

		found, err = l.Find(ctx, "alice.example.test", 1)
		require.NoError(t, err)
		assert.Equal(t, []tessera.Entry{{Index: 3, Entry: alice2}}, found, "from past the first entry")
		found, err = l.Find(ctx, "alice.example.test", 3)
		require.NoError(t, err)
		assert.Len(t, found, 1, "from the entry's own index")
		found, err = l.Find(ctx, "alice.example.test", 4)
		require.NoError(t, err)
		assert.Empty(t, found, "from past the log's size")
		found, err = l.Find(ctx, "carol.example.test", 0)
		require.NoError(t, err)
		assert.Empty(t, found, "an agent with no entries")

		found, err = l.Find(ctx, "alice.example.test", 0)
		require.NoError(t, err)
		inexact := []byte(`{"fqdn":"alice.example.test","n":0} `)
		for _, f := range found {
			assert.False(t, bytes.Equal(f.Entry, inexact), "the bytes are the ones appended, so inexact bytes match nothing")
		}
	}
	t.Run("after appends", func(t *testing.T) { check(t, l) })
	require.NoError(t, l.Close(ctx))
	t.Run("after a reopen", func(t *testing.T) { check(t, open(t, dir, keyFile, witnessFile)) })
}
