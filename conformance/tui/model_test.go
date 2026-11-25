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
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/cucumber/godog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/conformance"
)

// coreScenarios lists the core scenarios the tags select, with the
// pickles the run would report them by.
func coreScenarios(t *testing.T, tags string) ([]*scenarioRow, []*godog.Scenario) {
	t.Helper()
	opts := godog.Options{FS: conformance.Features, Paths: []string{conformance.SuiteCore.Path()}, Tags: tags}
	rows, err := listScenarios(opts)
	require.NoError(t, err)
	features, err := godog.TestSuite{Options: &opts}.RetrieveFeatures()
	require.NoError(t, err)
	var pickles []*godog.Scenario
	for _, f := range features {
		pickles = append(pickles, f.Pickles...)
	}
	require.Len(t, pickles, len(rows))
	return rows, pickles
}

func key(s string) tea.KeyMsg {
	switch s {
	case "tab":
		return tea.KeyMsg{Type: tea.KeyTab}
	case "enter":
		return tea.KeyMsg{Type: tea.KeyEnter}
	case "left":
		return tea.KeyMsg{Type: tea.KeyLeft}
	case "right":
		return tea.KeyMsg{Type: tea.KeyRight}
	case "up":
		return tea.KeyMsg{Type: tea.KeyUp}
	case "down":
		return tea.KeyMsg{Type: tea.KeyDown}
	}
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)}
}

func plain(s string) string {
	var b strings.Builder
	inEscape := false
	for _, r := range s {
		switch {
		case r == '\x1b':
			inEscape = true
		case inEscape && r == 'm':
			inEscape = false
		case !inEscape:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func TestListScenariosNamesThemAsTheReportsDo(t *testing.T) {
	rows, _ := coreScenarios(t, "@jwks-host,@health")
	require.Len(t, rows, 6)
	assert.Equal(t, "core", rows[0].suite)
	assert.Equal(t, "agent-jwks", rows[0].feature)
	assert.Equal(t, "jwks-host: with a port", rows[0].name)
	assert.Equal(t, "jwks-host: the zone apex", rows[4].name)
	assert.Equal(t, "health", rows[5].name)
	require.Len(t, rows[5].steps, 2)
	assert.Equal(t, "When", rows[5].steps[0].keyword)
	assert.Equal(t, "the runner reads /health", rows[5].steps[0].text)
	assert.Equal(t, "Then", rows[5].steps[1].keyword)
}

func TestModelFollowsTheRunAndShowsTheExchanges(t *testing.T) {
	rows, pickles := coreScenarios(t, "@health")
	s := &Stepper{}
	m := newModel(s, nil, "http://registry.test", "", rows)
	m.Update(tea.WindowSizeMsg{Width: 140, Height: 40})
	health := pickles[0]

	m.Update(ScenarioStarted{Scenario: health})
	m.Update(StepStarted{Scenario: health, Step: health.Steps[0]})
	m.Update(Paused{Scenario: health, Step: health.Steps[0]})
	view := plain(m.View())
	assert.Contains(t, view, "paused before: When the runner reads /health")
	assert.Contains(t, view, "no requests yet")
	assert.Equal(t, health.Steps[0].Id, m.selectedStep().id, "the cursor follows the running step")

	m.Update(Exchange{Seq: 1, StepID: health.Steps[0].Id, Method: http.MethodGet, URL: "http://registry.test/health", Status: 200, RequestHeader: http.Header{"Accept": {"application/json"}}, ResponseHeader: http.Header{"Content-Type": {"application/json"}}, ResponseBody: []byte(`{"status":"ok","checks":{}}`)})
	view = plain(m.View())
	assert.Contains(t, view, "#1   GET  /health  200")
	for i, l := range strings.Split(view, "\n") {
		assert.Equalf(t, 140, lipgloss.Width(l), "line %d spans the terminal: %q", i, l)
	}
	assert.Contains(t, view, "Accept: application/json")
	assert.Contains(t, view, "HTTP 200 OK")
	assert.Contains(t, view, "\"status\": \"ok\"", "the body is pretty-printed")

	// n releases the paused step through the Stepper.
	s.mu.Lock()
	release := make(chan struct{})
	s.release = release
	s.mu.Unlock()
	m.Update(key("n"))
	select {
	case <-release:
	default:
		t.Fatal("n did not release the step")
	}

	m.Update(StepFinished{Scenario: health, Step: health.Steps[0], Status: godog.StepPassed})
	m.Update(StepStarted{Scenario: health, Step: health.Steps[1]})
	m.Update(StepFinished{Scenario: health, Step: health.Steps[1], Status: godog.StepFailed, Err: errors.New("GET /health returned HTTP 503, want 200")})
	m.Update(ScenarioFinished{Scenario: health, Err: errors.New("GET /health returned HTTP 503, want 200")})
	view = plain(m.View())
	assert.Contains(t, view, "health FAIL")
	assert.Contains(t, view, "GET /health returned HTTP 503, want 200")
	assert.Equal(t, statusFail, rows[0].status)
	assert.Equal(t, statusPass, rows[0].steps[0].status)

	_, cmd := m.Update(runFinished{status: 1})
	assert.Nil(t, cmd, "the steps carried their snapshots, so nothing to refresh")
	assert.Contains(t, plain(m.View()), "finished, exit 1")
}

func TestModelKeepsEachStepsSnapshotAndMarksAStatusChange(t *testing.T) {
	rows, pickles := coreScenarios(t, "@health,@version")
	s := &Stepper{}
	source := &HTTPSource{Target: &conformance.Target{BaseURL: stubRegistry(t).URL}}
	m := newModel(s, source, "http://registry.test", "", rows)
	m.Update(tea.WindowSizeMsg{Width: 140, Height: 40})
	health, version := pickles[0], pickles[1]
	at := func(h, min, sec int) time.Time { return time.Date(2026, 10, 23, h, min, sec, 0, time.UTC) }
	m.Update(Exchange{Seq: 1, StepID: rows[0].steps[0].id, Method: http.MethodPost, URL: "http://registry.test/api/v1/agent", Status: 201, ResponseBody: []byte(`{"domain":"a.test"}`)})

	m.Update(ScenarioStarted{Scenario: health})
	m.Update(StepStarted{Scenario: health, Step: health.Steps[0]})
	_, cmd := m.Update(Paused{Scenario: health, Step: health.Steps[0]})
	require.NotNil(t, cmd, "the first pause reads the state, since no step has")
	first := cmd()
	m.Update(StepFinished{Scenario: health, Step: health.Steps[0], Status: godog.StepPassed, Snapshot: &Snapshot{Taken: at(9, 0, 1), Agent: "a.test", Status: "PENDING"}})
	m.Update(first)
	assert.Equal(t, "PENDING", rows[0].steps[0].snapshot.Status, "a read from before the step landing late does not replace the step's own")
	assert.Equal(t, "PENDING", m.snapshot.Status)
	m.Update(StepStarted{Scenario: health, Step: health.Steps[1]})
	_, cmd = m.Update(Paused{Scenario: health, Step: health.Steps[1]})
	assert.Nil(t, cmd, "later pauses show the last step's snapshot")
	m.Update(StepFinished{Scenario: health, Step: health.Steps[1], Status: godog.StepPassed, Snapshot: &Snapshot{Taken: at(9, 0, 2), Agent: "a.test", Status: "VERIFIED"}})
	m.Update(ScenarioFinished{Scenario: health})
	m.Update(ScenarioStarted{Scenario: version})
	m.Update(StepStarted{Scenario: version, Step: version.Steps[0]})
	m.Update(StepFinished{Scenario: version, Step: version.Steps[0], Status: godog.StepPassed, Snapshot: &Snapshot{Taken: at(9, 0, 3), Agent: "a.test", Status: "VERIFIED"}})
	m.Update(StepStarted{Scenario: version, Step: version.Steps[1]})
	m.Update(Paused{Scenario: version, Step: version.Steps[1]})

	assert.Same(t, rows[1].steps[0].snapshot, m.snapshot, "the latest is the last finished step's")
	assert.Same(t, rows[1].steps[0], m.last)
	col, changed := m.statusColumn(rows[0].steps[0])
	assert.Equal(t, "a.test PENDING", col, "the first snapshot names the agent")
	assert.True(t, changed)
	col, changed = m.statusColumn(rows[0].steps[1])
	assert.Equal(t, "VERIFIED", col)
	assert.True(t, changed, "PENDING to VERIFIED is a flip")
	col, changed = m.statusColumn(rows[1].steps[0])
	assert.Equal(t, "VERIFIED", col)
	assert.False(t, changed, "unchanged across the scenario boundary")
	col, _ = m.statusColumn(rows[1].steps[1])
	assert.Empty(t, col, "the paused step has not run")

	m.Update(key("right"))
	view := plain(m.View())
	for _, l := range strings.Split(view, "\n") {
		if strings.Contains(l, "the runner reads /health") {
			assert.Regexp(t, `a\.test PENDING\s*│`, l, "the status sits in the right-hand column")
		}
	}
	assert.Contains(t, view, "after When the runner reads /version", "following the run, the pane shows the state after the last finished step")
	assert.Contains(t, view, "status VERIFIED")
	assert.Contains(t, view, "read at 09:00:03")

	assert.Equal(t, paneSteps, m.focus, "switching tabs leaves the focus on the step pane")
	m.Update(key("g"))
	m.Update(key("j"))
	m.Update(key("j"))
	require.Same(t, rows[0].steps[1], m.selectedStep())
	view = plain(m.View())
	assert.Contains(t, view, "after Then the registry answers 200 with:")
	assert.Contains(t, view, "read at 09:00:02", "the cursor's step shows its own snapshot")

	m.Update(key("k"))
	m.Update(key("k"))
	assert.Nil(t, m.selectedStep(), "the scenario's line")
	assert.Contains(t, plain(m.View()), "read at 09:00:03", "a line without a snapshot shows the latest")

	_, cmd = m.Update(key("R"))
	require.NotNil(t, cmd)
	m.Update(cmd())
	assert.Same(t, m.snapshot, m.last.snapshot, "R re-reads the state the last step left")
	assert.Equal(t, "VERIFIED", m.last.snapshot.Status)
	assert.Contains(t, plain(m.View()), "after When the runner reads /version")
}

func TestModelNoticesTheRegisteredAgentAndShowsTheState(t *testing.T) {
	rows, _ := coreScenarios(t, "@register")
	s := &Stepper{}
	source := &HTTPSource{Target: &conformance.Target{BaseURL: stubRegistry(t).URL}}
	m := newModel(s, source, "http://registry.test", "", rows)
	m.Update(tea.WindowSizeMsg{Width: 140, Height: 40})

	m.Update(Exchange{Seq: 1, StepID: rows[0].steps[0].id, Method: http.MethodPost, URL: "http://registry.test/api/v1/agent", Status: 201, ResponseBody: []byte(`{"id":"a.test","domain":"a.test"}`)})
	assert.Equal(t, stubAgent, m.agent)

	m.Update(key("right"))
	assert.Contains(t, plain(m.View()), "no snapshot yet")
	_, cmd := m.Update(key("R"))
	require.NotNil(t, cmd)
	m.Update(cmd())
	view := plain(m.View())
	assert.Contains(t, view, "agent a.test")
	assert.Contains(t, view, "_dnsid record")
	assert.Contains(t, view, "gi  registry.test")
	assert.Contains(t, view, "ku  https://a.test/.well-known/jwks.json")
	assert.Contains(t, view, "signed TXT record")
	assert.Contains(t, view, "name _dnsid.a.test.   TTL 300")
	assert.Contains(t, view, "verifies against ek")
	assert.Contains(t, view, "health   GET")
	state := plain(m.stateView())
	assert.Contains(t, state, "record   POST http://")
	assert.Contains(t, state, "signature POST http://")
	assert.Contains(t, state, "HTTP 202")
	assert.Contains(t, state, "su       GET https://test/.well-known/dnsid/status/a.test  HTTP 404")

	m.Update(key("?"))
	assert.Contains(t, plain(m.View()), "run the step the runner is paused before")
}

func TestModelQuitFreesTheRunner(t *testing.T) {
	rows, _ := coreScenarios(t, "@health")
	s := &Stepper{}
	m := newModel(s, nil, "http://registry.test", "", rows)
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	_, cmd := m.Update(key("q"))
	require.NotNil(t, cmd)
	assert.IsType(t, tea.QuitMsg{}, cmd())
	s.mu.Lock()
	defer s.mu.Unlock()
	assert.True(t, s.free, "the run finishes without pausing once the TUI is left")
}

func TestModelMovesTheCursorOverScenariosAndSteps(t *testing.T) {
	rows, _ := coreScenarios(t, "@health,@version")
	m := newModel(&Stepper{}, nil, "http://registry.test", "", rows)
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	assert.Nil(t, m.selectedStep())
	m.Update(key("j"))
	assert.Equal(t, "health", m.lines[m.cursor].scenario.name, "headings are skipped")
	m.Update(key("j"))
	require.NotNil(t, m.selectedStep())
	assert.Equal(t, "the runner reads /health", m.selectedStep().text)
	assert.False(t, m.follow)
	m.Update(key("j"))
	m.Update(key("j"))
	assert.Nil(t, m.selectedStep(), "the version scenario's line")
	assert.Equal(t, "version", m.lines[m.cursor].scenario.name)
	m.Update(key("tab"))
	assert.Equal(t, paneExchanges, m.focus)
	m.Update(key("tab"))
	assert.Equal(t, paneDetail, m.focus)
	m.Update(key("tab"))
	assert.Equal(t, paneSteps, m.focus)
}

func TestModelSwitchesTabsWithLeftAndRight(t *testing.T) {
	rows, _ := coreScenarios(t, "@health,@version")
	m := newModel(&Stepper{}, nil, "http://registry.test", "", rows)
	m.Update(tea.WindowSizeMsg{Width: 140, Height: 40})
	assert.Equal(t, tabExchanges, m.tab)
	assert.Contains(t, plain(m.View()), "[exchanges]  server state   DNS records")

	m.Update(key("right"))
	assert.Equal(t, tabState, m.tab)
	assert.Equal(t, paneSteps, m.focus, "the focus stays on the step pane")
	view := plain(m.View())
	assert.Contains(t, view, " exchanges  [server state]  DNS records")
	assert.Contains(t, view, "no snapshot yet")
	for i, l := range strings.Split(view, "\n") {
		assert.Equalf(t, 140, lipgloss.Width(l), "line %d spans the terminal: %q", i, l)
	}

	m.Update(key("right"))
	assert.Equal(t, tabDNS, m.tab)
	assert.Contains(t, plain(m.View()), "no --resolver: the DNS records are not read")
	m.Update(key("right"))
	assert.Equal(t, tabExchanges, m.tab, "wraps round")
	m.Update(key("left"))
	assert.Equal(t, tabDNS, m.tab)

	m.Update(key("down"))
	m.Update(key("down"))
	assert.Equal(t, tabDNS, m.tab, "down moves the cursor, not the tab")
	require.NotNil(t, m.selectedStep())
	assert.Equal(t, "the runner reads /health", m.selectedStep().text)
	m.Update(key("up"))
	assert.Nil(t, m.selectedStep())
	m.Update(key("v"))
	assert.Equal(t, tabDNS, m.tab, "v is no longer a key")

	m.Update(key("tab"))
	assert.Equal(t, paneDNS, m.focus)
	m.Update(key("left"))
	assert.Equal(t, tabState, m.tab)
	assert.Equal(t, paneState, m.focus, "a focused right-hand pane follows the tab")
	m.Update(key("left"))
	assert.Equal(t, paneExchanges, m.focus)
	m.Update(key("tab"))
	assert.Equal(t, paneDetail, m.focus)
}

func TestModelShowsTheDNSRecords(t *testing.T) {
	rows, _ := coreScenarios(t, "@register")
	s := &Stepper{}
	signed := signedValue(t, fixturePrivate(t, "rfc8037-private"))
	resolver := &fakeResolver{txt: map[string][]string{"_dnsid.a.test.": {signed}}, ip4: map[string][]net.IP{"a.test.": {net.ParseIP("127.0.0.1")}}}
	source := &HTTPSource{Target: &conformance.Target{BaseURL: stubRegistry(t).URL, Resolver: "127.0.0.1:5353"}, Resolver: resolver}
	m := newModel(s, source, "http://registry.test", "127.0.0.1:5353", rows)
	m.Update(tea.WindowSizeMsg{Width: 140, Height: 40})
	m.Update(key("left"))
	assert.Equal(t, tabDNS, m.tab)
	assert.Contains(t, plain(m.View()), "no snapshot yet")

	_, cmd := m.Update(key("R"))
	require.NotNil(t, cmd)
	m.Update(cmd())
	assert.Contains(t, plain(m.View()), "no agent registered yet: nothing to look up")

	m.Update(Exchange{Seq: 1, StepID: rows[0].steps[0].id, Method: http.MethodPost, URL: "http://registry.test/api/v1/agent", Status: 201, ResponseBody: []byte(`{"id":"a.test","domain":"a.test"}`)})
	_, cmd = m.Update(key("R"))
	require.NotNil(t, cmd)
	m.Update(cmd())
	view := plain(m.View())
	assert.Contains(t, view, "agent a.test   resolver 127.0.0.1:5353   read at ")
	assert.Contains(t, view, "_dnsid.a.test TXT    1 record  matches the record the registry signed")
	assert.Contains(t, view, "    "+signed[:60])
	assert.Contains(t, view, "a.test A      1 record")
	assert.Contains(t, view, "    127.0.0.1")
	assert.Contains(t, view, "a.test AAAA   no record")
	assert.Contains(t, view, "a.test CNAME  no record")
	for i, l := range strings.Split(view, "\n") {
		assert.Equalf(t, 140, lipgloss.Width(l), "line %d spans the terminal: %q", i, l)
	}

	resolver.txt["_dnsid.a.test."] = []string{"v=dnsid-draft-01;stale"}
	_, cmd = m.Update(key("R"))
	m.Update(cmd())
	assert.Contains(t, plain(m.View()), "1 record  differs from the record the registry signed")

	delete(resolver.txt, "_dnsid.a.test.")
	_, cmd = m.Update(key("R"))
	m.Update(cmd())
	assert.Contains(t, plain(m.View()), "TXT    no record  the registry signed a record; none is served")

	resolver.err = &net.DNSError{Err: "read: connection refused", Name: "a.test."}
	_, cmd = m.Update(key("R"))
	m.Update(cmd())
	assert.Contains(t, plain(m.View()), "TXT    through 127.0.0.1:5353: read: connection refused")
}
