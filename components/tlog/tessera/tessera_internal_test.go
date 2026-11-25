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

package tessera

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	formatlog "github.com/transparency-dev/formats/log"
	tesseralib "github.com/transparency-dev/tessera"
	"github.com/transparency-dev/tessera/api/layout"
	"golang.org/x/mod/sumdb/note"
	sumdbtlog "golang.org/x/mod/sumdb/tlog"

	"github.com/dnsid-ai/server/components/tlog"
	"github.com/dnsid-ai/server/testkeys"
)

// TestSignerRefusesAfterClose: tessera's checkpoint publisher outlives
// Close, so the log key signs nothing once the log is closed.
func TestSignerRefusesAfterClose(t *testing.T) {
	ctx := context.Background()
	l, err := Open(ctx, Options{Dir: t.TempDir(), Prefix: "https://registry.example.test/tlog", Scope: "public"})
	require.NoError(t, err)
	_, err = l.signer.Sign([]byte("checkpoint\n"))
	require.NoError(t, err, "an open log signs")

	require.NoError(t, l.Close(ctx))
	_, err = l.signer.Sign([]byte("checkpoint\n"))
	assert.ErrorIs(t, err, errClosed)
}

// limitedFindReader fails if Find scans beyond its first bundle.
type limitedFindReader struct {
	tesseralib.LogReader
	bundle     []byte
	reads      chan uint64
	checkpoint func(context.Context) ([]byte, error)
}

func (*limitedFindReader) NextIndex(context.Context) (uint64, error) {
	return layout.EntryBundleWidth + 1, nil
}

func (r *limitedFindReader) ReadEntryBundle(_ context.Context, index uint64, _ uint8) ([]byte, error) {
	r.reads <- index
	if index != 0 {
		return nil, assert.AnError
	}
	return r.bundle, nil
}

func (r *limitedFindReader) ReadCheckpoint(ctx context.Context) ([]byte, error) {
	return r.checkpoint(ctx)
}

func TestFindLimitedReadWaitsForCheckpoint(t *testing.T) {
	const origin = "registry.example.test/tlog"
	dir := t.TempDir()
	for _, key := range []struct{ file, name, fixture string }{
		{"log.key", origin, "ed25519-a-private"},
		{"witness.key", "witness." + origin, "ed25519-c-private"},
	} {
		// Encode the existing fixture seeds as note keys.
		skey, _, err := note.GenerateKey(bytes.NewReader(testkeys.Private(t, key.fixture).Seed()), key.name)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(dir, key.file), []byte(skey), 0o600))
	}
	keys, err := tlog.OpenKeys(origin, filepath.Join(dir, "log.key"), filepath.Join(dir, "witness.key"), nil)
	require.NoError(t, err)
	entry := []byte("not JSON")
	raw := bytes.Repeat(append(binary.BigEndian.AppendUint16(nil, uint16(len(entry))), entry...), layout.EntryBundleWidth)
	root := sumdbtlog.RecordHash(entry)
	checkpoint, err := note.Sign(&note.Note{Text: string((&formatlog.Checkpoint{Origin: origin, Size: 1, Hash: root[:]}).Marshal())}, keys.LogSigner())
	require.NoError(t, err)

	for _, name := range []string{"published", "cancelled", "invalid signature", "invalid root length"} {
		t.Run(name, func(t *testing.T) {
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			published := make(chan struct{})
			cp := checkpoint
			switch name {
			case "invalid signature":
				cp = bytes.Replace(cp, []byte("\n1\n"), []byte("\n2\n"), 1)
			case "invalid root length":
				cp, err = note.Sign(&note.Note{Text: string((&formatlog.Checkpoint{Origin: origin, Size: 1, Hash: root[:len(root)-1]}).Marshal())}, keys.LogSigner())
				require.NoError(t, err)
				_, err = keys.Cosign(cp)
				require.NoError(t, err, "Cosign accepts the signed checkpoint before policy validation")
			}
			reader := &limitedFindReader{bundle: raw, reads: make(chan uint64, 4)}
			reader.checkpoint = func(context.Context) ([]byte, error) {
				select {
				case <-published:
					return cp, nil
				default:
					return nil, os.ErrNotExist
				}
			}
			l := &Log{prefix: "https://" + origin, scope: "public", keys: keys, reader: reader}
			request, cancel := context.WithCancel(ctx)
			defer cancel()
			type result struct {
				entries []Entry
				err     error
			}
			done := make(chan result, 1)
			go func() {
				entries, err := l.Find(request, "", 0, 1)
				done <- result{entries, err}
			}()
			select {
			case index := <-reader.reads:
				assert.Zero(t, index)
			case <-time.After(time.Second):
				t.Fatal("Find did not read its first bundle")
			}
			select {
			case got := <-done:
				t.Fatalf("Find returned before publication: %+v", got)
			case <-time.After(20 * time.Millisecond):
			}
			if name == "cancelled" {
				cancel()
			} else {
				close(published)
			}
			select {
			case got := <-done:
				switch name {
				case "published":
					require.NoError(t, got.err)
					assert.Equal(t, []Entry{{Index: 0, Entry: entry}}, got.entries)
				case "cancelled":
					assert.ErrorIs(t, got.err, context.Canceled)
					assert.Empty(t, got.entries)
				case "invalid signature":
					assert.ErrorContains(t, got.err, "not signed by the log key")
					assert.Empty(t, got.entries)
				case "invalid root length":
					assert.ErrorContains(t, got.err, "checkpoint root length 31, want 32")
					assert.Empty(t, got.entries)
				}
			case <-time.After(time.Second):
				t.Fatal("Find did not finish after publication or cancellation")
			}
			assert.Empty(t, reader.reads, "the result limit stops reads before the second bundle")
		})
	}
}
