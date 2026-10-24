package tui

import (
	"errors"
	"net/http"
	"strings"
	"testing"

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
	m := newModel(s, nil, "http://registry.test", rows)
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
	assert.Nil(t, cmd, "no state source, so nothing to refresh")
	assert.Contains(t, plain(m.View()), "finished, exit 1")
}

func TestModelNoticesTheRegisteredAgentAndShowsTheState(t *testing.T) {
	rows, _ := coreScenarios(t, "@register")
	s := &Stepper{}
	source := &HTTPSource{Target: &conformance.Target{BaseURL: stubRegistry(t).URL}}
	m := newModel(s, source, "http://registry.test", rows)
	m.Update(tea.WindowSizeMsg{Width: 140, Height: 40})

	m.Update(Exchange{Seq: 1, StepID: rows[0].steps[0].id, Method: http.MethodPost, URL: "http://registry.test/api/v1/agent", Status: 201, ResponseBody: []byte(`{"id":"a.test","domain":"a.test"}`)})
	assert.Equal(t, stubAgent, m.agent)

	m.Update(key("v"))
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
	m := newModel(s, nil, "http://registry.test", rows)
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
	m := newModel(&Stepper{}, nil, "http://registry.test", rows)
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
