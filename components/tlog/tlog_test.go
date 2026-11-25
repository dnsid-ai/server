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

package tlog_test

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	formatlog "github.com/transparency-dev/formats/log"
	formatnote "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"

	"github.com/dnsid-ai/server/components/tlog"
)

const origin = "registry.example.test/tlog"

// emptyCheckpoint is the checkpoint of an empty tree at origin, unsigned.
var emptyCheckpoint = formatlog.Checkpoint{Origin: origin, Size: 0, Hash: make([]byte, 32)}.Marshal()

func TestOrigin(t *testing.T) {
	got, scope, err := tlog.Origin("https://registry.example.test/tlog", "")
	require.NoError(t, err)
	assert.Equal(t, origin, got)
	assert.Equal(t, tlog.DefaultScope, scope)

	got, scope, err = tlog.Origin("http://127.0.0.1:8080/tlog", "private-lab")
	require.NoError(t, err)
	assert.Equal(t, "127.0.0.1:8080/tlog", got)
	assert.Equal(t, "private-lab", scope)

	for _, prefix := range []string{"https://registry.example.test/tlog/", "https://Registry.example.test/tlog", "http://registry.example.test/tlog"} {
		_, _, err := tlog.Origin(prefix, "public")
		assert.ErrorContains(t, err, prefix)
	}
	_, _, err = tlog.Origin("https://registry.example.test/tlog", "staging")
	assert.ErrorContains(t, err, "staging")
}

func TestCosign(t *testing.T) {
	now := time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC)
	keys, err := tlog.OpenKeys(origin, "", "", func() time.Time { return now })
	require.NoError(t, err)

	signed, err := note.Sign(&note.Note{Text: string(emptyCheckpoint)}, keys.LogSigner())
	require.NoError(t, err)
	cosigned, err := keys.Cosign(signed)
	require.NoError(t, err)

	policy, err := c2sptlog.ParsePolicy(keys.PolicyDocument())
	require.NoError(t, err)
	witness, err := formatnote.NewVerifierForCosignatureV1(keys.WitnessKey())
	require.NoError(t, err)
	_, _, n, err := formatlog.ParseCheckpoint(cosigned, origin, policy.LogVerifier, witness)
	require.NoError(t, err)
	require.Len(t, n.Sigs, 2)
	stamp, err := formatnote.CoSigV1Timestamp(n.Sigs[1])
	require.NoError(t, err)
	assert.True(t, stamp.Equal(now))

	t.Run("a checkpoint the log key did not sign is refused", func(t *testing.T) {
		other, err := tlog.OpenKeys(origin, "", "", nil)
		require.NoError(t, err)
		forged, err := note.Sign(&note.Note{Text: string(emptyCheckpoint)}, other.LogSigner())
		require.NoError(t, err)
		_, err = keys.Cosign(forged)
		assert.ErrorContains(t, err, "not signed by the log key")
	})
}

func TestOpenKeysRefusesAnotherOrigin(t *testing.T) {
	data := t.TempDir()
	keyFile := filepath.Join(data, "log.key")
	skey, _, err := note.GenerateKey(rand.Reader, "other.example.test/tlog")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(keyFile, []byte(skey+"\n"), 0o600))

	_, err = tlog.OpenKeys(origin, keyFile, filepath.Join(data, "log-witness.key"), nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "other.example.test/tlog")
	assert.Contains(t, err.Error(), origin)
}
