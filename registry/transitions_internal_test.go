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

package registry

import (
	"maps"
	"slices"
	"testing"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/stretchr/testify/assert"
)

// TestTransitionTableCoversEveryState checks that the table is keyed by
// exactly dnsid-go's six states, so a state the SDK adds or renames fails
// here.
func TestTransitionTableCoversEveryState(t *testing.T) {
	want := dnsidlog.AgentStates()
	slices.Sort(want)
	got := slices.Sorted(maps.Keys(transitions))
	assert.Equal(t, want, got, "transition table states")
}
