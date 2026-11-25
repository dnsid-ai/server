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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/registry"
)

// fakeLog is a TransparencyLog that records nothing: enough to be handed to New.
type fakeLog struct{ prefix string }

func (l fakeLog) Prefix() string                                 { return l.prefix }
func (l fakeLog) Scope() string                                  { return "public" }
func (l fakeLog) Append(context.Context, []byte) (uint64, error) { return 0, nil }
func (l fakeLog) Size(context.Context) (uint64, error)           { return 0, nil }
func (l fakeLog) Find(context.Context, string, uint64, uint64) ([]registry.LoggedEntry, error) {
	return nil, nil
}
func (l fakeLog) Checkpoint(context.Context) ([]byte, error) { return nil, nil }
func (l fakeLog) PolicyDocument() []byte                     { return nil }
func (l fakeLog) Close(context.Context) error                { return nil }

func TestNewTakesATransparencyLog(t *testing.T) {
	l := fakeLog{prefix: "https://agents.example.test/tlog"}
	r, err := newWithDefaults(t, memoryStore(t), registry.Options{Zone: "agents.example.test", TransparencyLog: l})
	require.NoError(t, err)
	assert.Equal(t, l, r.TransparencyLog())
}

func TestExternalOrigin(t *testing.T) {
	got, err := registry.ExternalOrigin("Agents.Example.Test.", "")
	require.NoError(t, err)
	assert.Equal(t, "https://agents.example.test", got, "the zone, normalised, when nothing is configured")

	got, err = registry.ExternalOrigin("agents.example.test", "https://Registry.Example.Test/")
	require.NoError(t, err)
	assert.Equal(t, "https://registry.example.test", got, "what New stores")

	_, err = registry.ExternalOrigin("agents.example.test", "http://registry.example.test")
	require.Error(t, err)
	_, err = registry.ExternalOrigin("not a zone", "")
	require.Error(t, err)
}
