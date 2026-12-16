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
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// corpusDir is the request corpus the outline posts from.
const corpusDir = "testdata/requests"

// TestCorpusKeysMirrorTestkeys checks that testdata/keys holds the files
// of testkeys/keys and nothing else, byte for byte, since the runner
// cannot import that package and keeps copies instead.
func TestCorpusKeysMirrorTestkeys(t *testing.T) {
	source, err := filepath.Glob(filepath.Join("..", "testkeys", "keys", "*.json"))
	require.NoError(t, err)
	require.NotEmpty(t, source)
	mirror, err := filepath.Glob(filepath.Join("testdata", "keys", "*.json"))
	require.NoError(t, err)
	assert.Len(t, mirror, len(source), "testdata/keys has a file testkeys/keys lacks")
	for _, path := range source {
		want, err := os.ReadFile(path)
		require.NoError(t, err)
		got, err := os.ReadFile(filepath.Join("testdata", "keys", filepath.Base(path)))
		require.NoErrorf(t, err, "%s is not mirrored under testdata/keys", filepath.Base(path))
		assert.Equalf(t, string(want), string(got), "%s differs from testkeys/keys", filepath.Base(path))
	}
}

// TestCorpusRequestsCarryTheirKeys checks that each request fixture
// built from a key fixture carries that key as testdata/README.md says,
// so a row of the outline tests the refusal it names.
func TestCorpusRequestsCarryTheirKeys(t *testing.T) {
	cases := []struct {
		file, key string
		edit      map[string]any // members the request changes
	}{
		{"register-private-key.json", "ed25519-a-private", nil},
		{"register-x25519.json", "x25519", nil},
		{"register-p384.json", "p384", nil},
		{"register-p256-offcurve.json", "p256-offcurve", nil},
		{"register-p256-private.json", "p256-a-private", nil},
		{"register-noncanonical.json", "ed25519-noncanonical", nil},
		{"register-identity.json", "ed25519-identity", nil},
		{"register-use-enc.json", "ed25519-a", map[string]any{"use": "enc"}},
		{"register-outside-zone.json", "ed25519-a", nil},
		{"register-invalid-domain.json", "ed25519-a", nil},
		{"register-capabilities-fragment.json", "ed25519-a", nil},
		{"register-capabilities-http.json", "ed25519-a", nil},
		{"register-unknown-member.json", "ed25519-a", nil},
		{"register-no-fqdn.json", "ed25519-a", nil},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join(corpusDir, tc.file))
			require.NoError(t, err)
			var req struct {
				PublicKey map[string]any `json:"public_key"`
			}
			require.NoError(t, json.Unmarshal(raw, &req))
			var want map[string]any
			require.NoError(t, json.Unmarshal([]byte(fixture(t, tc.key)), &want))
			for k, v := range tc.edit {
				want[k] = v
			}
			assert.Equal(t, want, req.PublicKey)
		})
	}
}

// randomName matches the names the runner generates under the stub's zone.
var randomName = regexp.MustCompile(`[0-9a-f]{16}\.` + regexp.QuoteMeta(stubZone))

// TestAgentRegisterCorpusPasses checks that every row of the outline
// passes against a registry that refuses what the registry refuses, and
// that each file of the corpus reached it exactly once, byte for byte but
// for {name}, which the runner fills with a random name under --zone.
func TestAgentRegisterCorpusPasses(t *testing.T) {
	stub := &stubRegistrar{}
	status, out := runCore(t, stub.target(t), "@register-malformed")
	require.Equalf(t, 0, status, "report:\n%s", out)
	files, err := os.ReadDir(corpusDir)
	require.NoError(t, err)
	assert.Containsf(t, out, fmt.Sprintf("%d scenarios (%d passed)", len(files), len(files)), "the outline has a row per file")
	assert.Len(t, stub.bodies, len(files))
	for _, f := range files {
		want, err := os.ReadFile(filepath.Join(corpusDir, f.Name()))
		require.NoError(t, err)
		n := 0
		for _, got := range stub.bodies {
			if randomName.ReplaceAllString(string(got), "{name}") == string(want) {
				n++
			}
		}
		assert.Equalf(t, 1, n, "%s should reach the registry exactly once, as the file holds it", f.Name())
	}
	assert.Empty(t, stub.got.PublicKey, "no row should have registered an agent")
}

// TestAgentRegisterCorpusFails gives the registry one wrong behaviour at
// a time and checks every row fails with a detail naming the fault and
// the payload.
func TestAgentRegisterCorpusFails(t *testing.T) {
	cases := map[string]struct {
		stub   stubRegistrar
		detail string
	}{
		"accepts everything":   {stubRegistrar{lenient: true}, "POST /v2/agent with register-private-key.json returned HTTP 201, want 400"},
		"wrong status":         {stubRegistrar{refuse: answer{http.StatusUnprocessableEntity, badRequest}}, "with register-private-key.json returned HTTP 422, want 400"},
		"refuses without JSON": {stubRegistrar{refuse: answer{http.StatusBadRequest, "bad request\n"}}, "with register-not-json.txt body is not the expected JSON"},
		"refuses without code": {stubRegistrar{refuse: answer{http.StatusBadRequest, `{"message":"no"}`}}, "with register-empty.txt returned no error code"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			status, out := runCore(t, tc.stub.target(t), "@register-malformed")
			assert.Equalf(t, 1, status, "report:\n%s", out)
			assert.Contains(t, out, tc.detail)
			assert.Contains(t, out, "19 scenarios (19 failed)")
		})
	}
}
