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
	"context"
	"errors"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/cucumber/godog"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	formatlog "github.com/transparency-dev/formats/log"

	"github.com/dnsid-ai/server/conformance"
)

// TestModelShowsTheTLog keeps a log with each of two steps' snapshots and
// checks the tlog tab shows the agent's entries, every entry newest
// first, a refused entry's reason, and the entries the second step added
// marked new.
func TestModelShowsTheTLog(t *testing.T) {
	rows, pickles := coreScenarios(t, "@health")
	m := newModel(&Stepper{}, nil, "http://registry.test", "", rows)
	m.Update(tea.WindowSizeMsg{Width: 140, Height: 50})
	m.Update(key("left"))
	require.Equal(t, tabTLog, m.tab)
	assert.Contains(t, plain(m.View()), "no snapshot yet")

	issued := TLogEntry{Index: 0, Type: "ISSUANCE", FQDN: "a.test", StreamID: "s1", State: "ACTIVE", EventID: "ev0", Raw: []byte(issuanceRaw)}
	other := TLogEntry{Index: 1, Type: "ISSUANCE", FQDN: "b.test", StreamID: "s2", State: "ACTIVE", Raw: []byte(`{"type":"ISSUANCE","fqdn":"b.test"}`)}
	revoked := TLogEntry{Index: 2, Type: "REVOCATION", FQDN: "a.test", StreamID: "s1", Seq: 1, State: "REVOKED", Raw: []byte(revocationRaw)}
	refused := TLogEntry{Index: 3, Type: "ISSUANCE", FQDN: "a.test", StreamID: "s1", ReplayErr: errors.New("duplicate issuance"), Raw: []byte(issuanceRaw)}
	sc := pickles[0]
	m.Update(ScenarioStarted{Scenario: sc})
	m.Update(StepStarted{Scenario: sc, Step: sc.Steps[0]})
	m.Update(StepFinished{Scenario: sc, Step: sc.Steps[0], Status: godog.StepPassed, Snapshot: &Snapshot{Agent: "a.test", TLog: tlogOf(issued, other)}})
	view := plain(m.View())
	assert.Contains(t, view, "log registry.test/tlog   size 2   witnesses 1 of 1")
	assert.Contains(t, view, "✓ checkpoint accepted")
	assert.Contains(t, view, "a.test's entries")
	assert.Contains(t, view, "0  ISSUANCE     seq 0  → ACTIVE")
	assert.Contains(t, view, "every entry, newest first (2)")
	assert.NotContains(t, view, "  new", "the first snapshot has nothing to compare with")
	assert.Contains(t, view, "entry 0, decoded", "the agent's latest entry is picked to start")

	m.Update(StepStarted{Scenario: sc, Step: sc.Steps[1]})
	m.Update(StepFinished{Scenario: sc, Step: sc.Steps[1], Status: godog.StepPassed, Snapshot: &Snapshot{Agent: "a.test", TLog: tlogOf(issued, other, revoked, refused)}})
	view = plain(m.View())
	assert.Contains(t, view, "2  REVOCATION   seq 1  → REVOKED  new")
	assert.Contains(t, view, "1  ISSUANCE     b.test")
	assert.NotContains(t, view, "b.test  new", "an entry the step before saw is not new")
	assert.Contains(t, view, "entry 3, decoded", "with nothing picked, the agent's latest entry is shown")

	m.Update(key("up"))
	require.Same(t, rows[0].steps[0], m.selectedStep())
	assert.Contains(t, plain(m.View()), "size 2", "the selected step's snapshot is shown")
}

// TestModelWalksAndDecodesTheTLog moves through the tlog tab's entries
// and checks the entry pane decodes the picked one.
func TestModelWalksAndDecodesTheTLog(t *testing.T) {
	rows, _ := coreScenarios(t, "@health")
	m := newModel(&Stepper{}, nil, "http://registry.test", "", rows)
	m.Update(tea.WindowSizeMsg{Width: 140, Height: 50})
	m.Update(key("left"))
	issued := TLogEntry{Index: 0, Type: "ISSUANCE", FQDN: "a.test", StreamID: "s1", State: "ACTIVE", EventID: "ev0", Raw: []byte(issuanceRaw)}
	revoked := TLogEntry{Index: 1, Type: "REVOCATION", FQDN: "a.test", StreamID: "s1", Seq: 1, State: "REVOKED", EventID: "ev1", Raw: []byte(revocationRaw)}
	refused := TLogEntry{Index: 2, Type: "ISSUANCE", FQDN: "a.test", StreamID: "s1", ReplayErr: errors.New("duplicate issuance"), Raw: []byte(issuanceRaw)}
	m.Update(snapshotMsg{snap: Snapshot{Agent: "a.test", TLog: tlogOf(issued, revoked, refused)}})

	m.Update(key("tab"))
	require.Equal(t, paneTLog, m.focus)
	view := plain(m.View())
	assert.Contains(t, view, "entry 2, decoded")
	assert.Contains(t, view, "✗ duplicate issuance")

	m.Update(key("k"))
	view = plain(m.View())
	assert.Contains(t, view, "entry 1, decoded")
	assert.Contains(t, view, "✓ signatures and chain verify, state → REVOKED")
	assert.Contains(t, view, "event id         ev1")
	assert.Contains(t, view, "type             REVOCATION")
	assert.Contains(t, view, "reason           keyCompromise")
	assert.Contains(t, view, "prev_event_id    ev0")
	assert.Contains(t, view, "sigs             ae signed with kid entity-kid")

	m.Update(key("k"))
	view = plain(m.View())
	assert.Contains(t, view, "entry 0, decoded")
	assert.Contains(t, view, "ts               2026-11-15T19:26:09Z (1794770769)")
	assert.Contains(t, view, "ek               OKP Ed25519 key, kid entity-kid")
	assert.Contains(t, view, "ae signed with kid entity-kid")
	assert.Contains(t, view, "op signed with kid op-kid")
	assert.Contains(t, view, "as logged")
	m.Update(key("k"))
	assert.Contains(t, plain(m.View()), "entry 0, decoded", "the first row stops the cursor")

	m.Update(key("G"))
	assert.Contains(t, plain(m.View()), "entry 0, decoded", "the whole log's oldest entry")
	m.Update(key("k"))
	assert.Contains(t, plain(m.View()), "entry 1, decoded")
	assert.Equal(t, tlogPick{index: 1, ok: true}, m.tlogPick, "picked in the whole log's section")

	m.Update(key("tab"))
	assert.Equal(t, paneTLogEntry, m.focus, "tab reaches the entry pane")
	m.Update(key("j"))
	assert.Equal(t, tlogPick{index: 1, ok: true}, m.tlogPick, "j scrolls the entry, not the pick")
}

const issuanceRaw = `{"ek":{"alg":"EdDSA","crv":"Ed25519","kid":"entity-kid","kty":"OKP","x":"AAAA"},"fqdn":"a.test","gi":"registry.test","kind":"dnsid.lifecycle","ku":{"alg":"EdDSA","crv":"Ed25519","kid":"op-kid","kty":"OKP","x":"BBBB"},"lr":"c2sp-tlog:public:https://registry.test/tlog#s1","seq":0,"sigs":{"ae":{"kid":"entity-kid","sig":"x"},"op":{"kid":"op-kid","sig":"y"}},"stream_id":"s1","ts":1794770769,"type":"ISSUANCE","v":1}`

const revocationRaw = `{"fqdn":"a.test","kind":"dnsid.lifecycle","prev_event_id":"ev0","prev_state_hash":"h0","reason":"keyCompromise","seq":1,"sigs":{"ae":{"kid":"entity-kid","sig":"z"}},"stream_id":"s1","ts":1794770770,"type":"REVOCATION","v":1}`

func tlogOf(entries ...TLogEntry) *TLog {
	return &TLog{Origin: "registry.test/tlog", Size: uint64(len(entries)), Witnesses: 1, Quorum: 1, Entries: entries}
}

func TestModelShowsAnUnreadableTLog(t *testing.T) {
	rows, _ := coreScenarios(t, "@health")
	m := newModel(&Stepper{}, nil, "http://registry.test", "", rows)
	m.Update(tea.WindowSizeMsg{Width: 140, Height: 40})
	m.Update(key("left"))
	m.Update(snapshotMsg{snap: Snapshot{Agent: "a.test", TLog: &TLog{Err: errors.New("GET https://test/tlog/checkpoint returned HTTP 404, want 200")}}})
	assert.Contains(t, plain(m.View()), "✗ the log could not be read: GET https://test/tlog/checkpoint returned HTTP 404")
	m.Update(snapshotMsg{snap: Snapshot{}})
	assert.Contains(t, plain(m.View()), "no agent's status has named a log yet")
}

// TestHTTPSourceReadsTheTLog reads the log the agent's status names,
// which the stub registry does not serve, so the snapshot keeps why.
func TestHTTPSourceReadsTheTLog(t *testing.T) {
	source := &HTTPSource{Target: &conformance.Target{BaseURL: stubRegistry(t).URL}}
	snap := source.Snapshot(context.Background(), stubAgent)
	require.NotNil(t, snap.TLog)
	assert.ErrorContains(t, snap.TLog.Err, "https://test/tlog/dnsid-policy")
	assert.Nil(t, source.Snapshot(context.Background(), "").TLog, "no agent names no log")

	gone := source.Snapshot(context.Background(), "gone.test")
	require.NotNil(t, gone.TLog, "a status that names no log reads the last one named")
	assert.ErrorContains(t, gone.TLog.Err, "https://test/tlog/dnsid-policy")
	assert.Nil(t, (&HTTPSource{Target: source.Target}).Snapshot(context.Background(), "gone.test").TLog, "no status has named a log")
}

// TestNewTLogCopiesTheView copies the checkpoint and each entry's fields
// and replay outcome from a LogView, through the shared bytes.
func TestNewTLogCopiesTheView(t *testing.T) {
	refused := errors.New("refused")
	view := &conformance.LogView{
		Checkpoint: &formatlog.Checkpoint{Origin: "test/tlog", Size: 2},
		Witnesses:  1, Quorum: 2, CheckpointErr: refused,
		Entries: []conformance.LogEntry{
			{Index: 0, Raw: []byte("a"), Type: "ISSUANCE", FQDN: "a.test", StreamID: "s", Seq: 0,
				Head: &c2sptlog.StreamHead{EventID: "event", State: c2sptlog.LifecycleState{Status: "ACTIVE"}}},
			{Index: 1, Raw: []byte("b"), Type: "KEY_ROTATION", FQDN: "a.test", StreamID: "s", Seq: 1, ReplayErr: refused},
		},
	}
	kept := []byte("kept")
	l := newTLog(view, func(i uint64, raw []byte) []byte {
		if i == 0 {
			return kept
		}
		return raw
	})
	assert.Equal(t, TLog{Origin: "test/tlog", Size: 2, Witnesses: 1, Quorum: 2, CheckpointErr: refused, Entries: []TLogEntry{
		{Index: 0, Raw: kept, Type: "ISSUANCE", FQDN: "a.test", StreamID: "s", State: "ACTIVE", EventID: "event"},
		{Index: 1, Raw: []byte("b"), Type: "KEY_ROTATION", FQDN: "a.test", StreamID: "s", Seq: 1, ReplayErr: refused},
	}}, *l)
}
