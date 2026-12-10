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

package tui

import (
	"errors"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	formatlog "github.com/transparency-dev/formats/log"

	"github.com/dnsid-ai/server/conformance"
)

// loadedExplorer is an explorer sized to a terminal with a log of three
// entries loaded: two agents' ISSUANCE entries and a refused duplicate.
func loadedExplorer(t *testing.T) *explorer {
	t.Helper()
	head := &c2sptlog.StreamHead{State: c2sptlog.LifecycleState{Status: "ACTIVE"}}
	view := &conformance.LogView{
		Checkpoint: &formatlog.Checkpoint{Origin: "registry.test/tlog", Size: 3, Hash: []byte{0xab}},
		Witnesses:  1, Quorum: 1,
		Entries: []conformance.LogEntry{
			{Index: 0, Type: "ISSUANCE", FQDN: "a.agents.test", StreamID: "s1", Raw: []byte(`{"type":"ISSUANCE"}`), Time: time.Unix(0, 0), Head: head},
			{Index: 1, Type: "ISSUANCE", FQDN: "b.agents.test", StreamID: "s2", Raw: []byte(`{}`), Head: head},
			{Index: 2, Type: "ISSUANCE", FQDN: "a.agents.test", StreamID: "s1", Raw: []byte(`{}`), ReplayErr: errors.New("duplicate issuance")},
		},
	}
	m := newExplorer(&conformance.Target{BaseURL: "http://registry.test"}, "", "")
	m.Update(tea.WindowSizeMsg{Width: 140, Height: 30})
	m.Update(loadedMsg{lr: "c2sp-tlog:public:https://registry.test/tlog#s1", view: view})
	return m
}

func press(m *explorer, ks ...string) {
	for _, k := range ks {
		msg := tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(k)}
		switch k {
		case "enter":
			msg = tea.KeyMsg{Type: tea.KeyEnter}
		case "esc":
			msg = tea.KeyMsg{Type: tea.KeyEsc}
		}
		m.Update(msg)
	}
}

func TestExplorerListsNewestFirst(t *testing.T) {
	m := loadedExplorer(t)
	assert.Equal(t, []int{2, 1, 0}, m.shown)
	out := m.View()
	assert.Contains(t, out, "registry.test/tlog")
	assert.Contains(t, out, "entries 3 of 3")
	assert.Contains(t, out, "duplicate issuance", "the newest entry is selected and its replay failure shown")
	press(m, "G")
	assert.Contains(t, m.View(), "signatures and chain verify")
}

func TestExplorerFilters(t *testing.T) {
	m := loadedExplorer(t)
	press(m, "/", "b", ".", "enter")
	assert.Equal(t, []int{1}, m.shown)
	press(m, "esc")
	assert.Len(t, m.shown, 3)
	assert.Equal(t, 1, m.shown[m.cursor], "the selection survives the filter")
	press(m, "g")

	press(m, "s")
	assert.Equal(t, []int{2, 0}, m.shown, "the selected entry's stream")
	assert.Contains(t, m.View(), "entries 2 of 3 matching s1")
	press(m, "esc", "j", "a")
	assert.Equal(t, []int{1}, m.shown, "the selected entry's agent")
}

func TestExplorerProvesOnEnter(t *testing.T) {
	m := loadedExplorer(t)
	press(m, "enter")
	require.Contains(t, m.proofs, uint64(2))
	assert.Contains(t, m.View(), "fetching the proof")
	m.Update(provedMsg{index: 2, proof: proof{size: 3}})
	assert.Contains(t, m.View(), "in the tree of size 3")
}

// TestExplorerRetriesAFailedProof fetches a proof again on enter after a
// fetch failed, and not after one succeeded.
func TestExplorerRetriesAFailedProof(t *testing.T) {
	m := loadedExplorer(t)
	press(m, "enter")
	m.Update(provedMsg{index: 2, proof: proof{err: errors.New("unreachable")}})
	press(m, "enter")
	assert.True(t, m.proofs[2].pending, "a failed proof is fetched again")
	m.Update(provedMsg{index: 2, proof: proof{size: 3}})
	press(m, "enter")
	assert.False(t, m.proofs[2].pending, "a proven entry is not fetched again")
}

func TestExplorerShowsLoadFailure(t *testing.T) {
	m := newExplorer(&conformance.Target{BaseURL: "http://registry.test"}, "", "")
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 20})
	m.Update(loadedMsg{err: errors.New("the registry lists no agents")})
	assert.Contains(t, m.View(), "the registry lists no agents")
	assert.Contains(t, m.View(), "r to retry")
}
