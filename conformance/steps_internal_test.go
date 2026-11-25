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

package conformance

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSpellHost checks the host spellings a feature file can ask for,
// and that an unknown placeholder or a host with no zone is a fault.
func TestSpellHost(t *testing.T) {
	const name = "a1b2.agents.example.test"
	cases := map[string]string{
		name:         name,
		"{name}":     name,
		"{name}:443": name + ":443",
		"{NAME}":     "A1B2.AGENTS.EXAMPLE.TEST",
		"{name}.":    name + ".",
		"{zone}":     "agents.example.test",
		"127.0.0.1":  "127.0.0.1",
		"[::1]:8443": "[::1]:8443",
		"x.{zone}":   "x.agents.example.test",
	}
	for spelling, want := range cases {
		got, err := spellHost(spelling, name)
		require.NoErrorf(t, err, "spelling %q", spelling)
		assert.Equalf(t, want, got, "spelling %q", spelling)
	}

	_, err := spellHost("{host}", name)
	require.Error(t, err)
	assert.Contains(t, err.Error(), `unknown host spelling "{host}"`)

	_, err = spellHost("{zone}", "solo")
	require.Error(t, err)
	assert.Contains(t, err.Error(), `"solo" has no zone`)
}
