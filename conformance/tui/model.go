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
	"path"
	"strings"

	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/cucumber/godog"
)

// scenarioRow is one scenario as the step pane shows it, named as the
// reports name it: the tag, with the first cell of its Examples row for
// an outline.
type scenarioRow struct {
	id, suite, feature, name string
	steps                    []*stepRow
	status                   string
	err                      error
}

// stepRow is one step of a scenario, the exchanges it made as indexes
// into the model's exchanges, and the registry's state once it ran.
type stepRow struct {
	id, keyword, text string
	scenario          *scenarioRow
	status            string
	err               error
	exchanges         []int
	snapshot          *Snapshot
}

// line is one row of the step pane: a suite or feature heading, a
// scenario or a step.
type line struct {
	indent   int
	text     string
	scenario *scenarioRow
	step     *stepRow
}

// selectable reports whether the cursor can rest on the line.
func (l line) selectable() bool { return l.scenario != nil }

type pane int

const (
	paneSteps pane = iota
	paneExchanges
	paneDetail
	paneState
	paneDNS
	paneTLog
	paneTLogEntry
)

// tab is one of the right-hand views: the exchanges, the server's state,
// the DNS records or the transparency log.
type tab int

const (
	tabExchanges tab = iota
	tabState
	tabDNS
	tabTLog
)

// tabNames names the tabs in their order on screen.
var tabNames = []string{"exchanges", "server state", "DNS records", "tlog"}

// runFinished says godog's run returned with the exit code.
type runFinished struct{ status int }

// snapshotMsg carries a snapshot the state source took on request and
// the step it was read after, nil before any.
type snapshotMsg struct {
	snap  Snapshot
	after *stepRow
}

// The statuses the panes show, PASS, FAIL and SKIPPED as the reports
// spell them.
const (
	statusRunning = "RUNNING"
	statusPass    = "PASS"
	statusFail    = "FAIL"
	statusSkipped = "SKIPPED"
)

// model is the TUI's state: the scenarios and their steps, the exchanges
// and snapshots attributed to them, the latest snapshot of the registry,
// and where the runner is paused.
type model struct {
	stepper  *Stepper
	source   StateSource
	baseURL  string
	resolver string

	scenarios  []*scenarioRow
	byScenario map[string]*scenarioRow
	bySteps    map[string]*stepRow
	lines      []line
	cursor     int
	follow     bool

	exchanges []Exchange
	selected  int
	agent     string

	// snapshot is the latest state read, and last the step it was read
	// after, nil when it was read before any step finished.
	snapshot   *Snapshot
	last       *stepRow
	refreshing bool

	paused  *stepRow
	running *stepRow
	done    bool
	status  int

	focus  pane
	tab    tab
	help   bool
	width  int
	height int
	steps  viewport.Model
	exch   viewport.Model
	detail viewport.Model
	state  viewport.Model
	dns    viewport.Model
	tlog   viewport.Model
	// tlogEntry shows the entry tlogPick selects in the tlog tab.
	tlogEntry viewport.Model
	tlogPick  tlogPick
}

// newModel builds the model for a run against baseURL, with resolver
// the nameserver the DNS records are read through, "" for none.
func newModel(stepper *Stepper, source StateSource, baseURL, resolver string, scenarios []*scenarioRow) *model {
	m := &model{stepper: stepper, source: source, baseURL: baseURL, resolver: resolver, follow: true, byScenario: map[string]*scenarioRow{}, bySteps: map[string]*stepRow{}}
	for _, sc := range scenarios {
		m.add(sc)
	}
	m.rebuild()
	return m
}

func (m *model) add(sc *scenarioRow) {
	m.scenarios = append(m.scenarios, sc)
	m.byScenario[sc.id] = sc
	for _, st := range sc.steps {
		st.scenario = sc
		m.bySteps[st.id] = st
	}
}

// newScenarioRow builds the row for a pickle. feature is the feature's
// name and example the first cell of the Examples row the pickle came
// from, "" for a plain scenario.
func newScenarioRow(p *godog.Scenario, feature, example string) *scenarioRow {
	sc := &scenarioRow{id: p.Id, suite: path.Base(path.Dir(p.Uri)), feature: feature, name: p.Name}
	if len(p.Tags) > 0 {
		sc.name = strings.TrimPrefix(p.Tags[0].Name, "@")
	}
	if example != "" {
		sc.name += ": " + example
	}
	for _, st := range p.Steps {
		sc.steps = append(sc.steps, &stepRow{id: st.Id, keyword: keyword(st), text: st.Text, scenario: sc})
	}
	return sc
}

// keyword is the step's keyword as its type gives it; an And takes the
// type of the step before it.
func keyword(st *godog.Step) string {
	switch string(st.Type) {
	case "Context":
		return "Given"
	case "Action":
		return "When"
	case "Outcome":
		return "Then"
	}
	return "*"
}

// scenario returns the row for the pickle, adding one when the run
// reached a scenario the model did not list.
func (m *model) scenario(p *godog.Scenario) *scenarioRow {
	if sc, ok := m.byScenario[p.Id]; ok {
		return sc
	}
	sc := newScenarioRow(p, "", "")
	m.add(sc)
	m.rebuild()
	return sc
}

func (m *model) step(p *godog.Scenario, st *godog.Step) *stepRow {
	sc := m.scenario(p)
	if row, ok := m.bySteps[st.Id]; ok {
		return row
	}
	row := &stepRow{id: st.Id, keyword: keyword(st), text: st.Text, scenario: sc}
	sc.steps = append(sc.steps, row)
	m.bySteps[st.Id] = row
	m.rebuild()
	return row
}

// rebuild lays the scenarios out as the step pane's lines.
func (m *model) rebuild() {
	m.lines = m.lines[:0]
	suite, feature := "", ""
	for _, sc := range m.scenarios {
		if sc.suite != suite {
			suite, feature = sc.suite, ""
			m.lines = append(m.lines, line{text: suite})
		}
		if sc.feature != feature && sc.feature != "" {
			feature = sc.feature
			m.lines = append(m.lines, line{indent: 1, text: feature})
		}
		m.lines = append(m.lines, line{indent: 2, text: sc.name, scenario: sc})
		for _, st := range sc.steps {
			m.lines = append(m.lines, line{indent: 3, text: st.keyword + " " + st.text, scenario: sc, step: st})
		}
	}
	if m.cursor >= len(m.lines) {
		m.cursor = max(0, len(m.lines)-1)
	}
}

// jumpTo puts the cursor on the step's line.
func (m *model) jumpTo(st *stepRow) {
	for i, l := range m.lines {
		if l.step == st {
			m.cursor = i
			m.selected = max(0, len(st.exchanges)-1)
			return
		}
	}
}

// selectedStep is the step under the cursor, nil on a scenario or heading.
func (m *model) selectedStep() *stepRow {
	if m.cursor < len(m.lines) {
		return m.lines[m.cursor].step
	}
	return nil
}

// selectedExchanges lists the exchanges of the step under the cursor, or
// of every step of the scenario under it.
func (m *model) selectedExchanges() []int {
	if m.cursor >= len(m.lines) {
		return nil
	}
	l := m.lines[m.cursor]
	if l.step != nil {
		return l.step.exchanges
	}
	if l.scenario == nil {
		return nil
	}
	var out []int
	for _, st := range l.scenario.steps {
		out = append(out, st.exchanges...)
	}
	return out
}

// move moves the cursor n selectable lines, up when negative.
func (m *model) move(n int) {
	dir := 1
	if n < 0 {
		dir, n = -1, -n
	}
	for ; n > 0; n-- {
		i := m.cursor + dir
		for i >= 0 && i < len(m.lines) && !m.lines[i].selectable() {
			i += dir
		}
		if i < 0 || i >= len(m.lines) {
			return
		}
		m.cursor = i
	}
	m.selected = max(0, len(m.selectedExchanges())-1)
}

func (m *model) Init() tea.Cmd { return nil }

// refresh reads the registry's state again off the event loop. The
// Stepper reads it after each step; this is for the first pause, before
// any step has run, and for R.
func (m *model) refresh() tea.Cmd {
	if m.source == nil || m.refreshing {
		return nil
	}
	m.refreshing = true
	source, agent, after := m.source, m.agent, m.last
	return func() tea.Msg {
		return snapshotMsg{snap: source.Snapshot(context.Background(), agent), after: after}
	}
}

func (m *model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.layout()
	case tea.KeyMsg:
		return m.key(msg)
	case ScenarioStarted:
		sc := m.scenario(msg.Scenario)
		sc.status = statusRunning
		for _, st := range sc.steps {
			st.status, st.err = "", nil
		}
	case StepStarted:
		st := m.step(msg.Scenario, msg.Step)
		st.status = statusRunning
		m.running, m.paused = st, nil
		if m.follow {
			m.jumpTo(st)
		}
	case Paused:
		m.paused = m.step(msg.Scenario, msg.Step)
		if m.snapshot == nil {
			return m, m.refresh()
		}
	case StepFinished:
		st := m.step(msg.Scenario, msg.Step)
		st.status, st.err = stepStatus(msg.Status), msg.Err
		if m.running == st {
			m.running = nil
		}
		if msg.Snapshot != nil {
			st.snapshot = msg.Snapshot
			m.snapshot, m.last = msg.Snapshot, st
		}
	case ScenarioFinished:
		sc := m.scenario(msg.Scenario)
		sc.status, sc.err = scenarioStatus(sc), msg.Err
	case Exchange:
		m.record(msg)
	case runFinished:
		m.done, m.status, m.paused, m.running = true, msg.status, nil, nil
	case snapshotMsg:
		m.refreshing = false
		if msg.after != m.last {
			break // a step finished meanwhile and brought a later read
		}
		snap := msg.snap
		m.snapshot = &snap
		if m.last != nil {
			m.last.snapshot = &snap
		}
	}
	return m, nil
}

// shown is the snapshot the state pane shows and the step it was read
// after: the snapshot of the step under the cursor when it has one,
// otherwise the latest. A step still to run has none, so with the
// cursor following the run the pane shows the current state.
func (m *model) shown() (*Snapshot, *stepRow) {
	if st := m.selectedStep(); st != nil && st.snapshot != nil {
		return st.snapshot, st
	}
	return m.snapshot, m.last
}

// statusBefore is the agent and status of the step's predecessor in the
// step pane that has a snapshot, so a change can be marked.
func (m *model) statusBefore(st *stepRow) (agent, status string, ok bool) {
	prev := m.snapshotBefore(st)
	if prev == nil {
		return "", "", false
	}
	return prev.Agent, prev.State, true
}

// snapshotBefore is the snapshot of the step's nearest predecessor in the
// step pane that has one, nil when none does.
func (m *model) snapshotBefore(st *stepRow) *Snapshot {
	var prev *Snapshot
	for _, l := range m.lines {
		if l.step == st {
			break
		}
		if l.step != nil && l.step.snapshot != nil {
			prev = l.step.snapshot
		}
	}
	return prev
}

// record files an exchange under its step and notices a registration
// that created an agent, whose name the state view reads under.
func (m *model) record(ex Exchange) {
	m.exchanges = append(m.exchanges, ex)
	i := len(m.exchanges) - 1
	if st, ok := m.bySteps[ex.StepID]; ok {
		st.exchanges = append(st.exchanges, i)
		if m.selectedStep() == st {
			m.selected = len(st.exchanges) - 1
		}
	}
	if agent := registeredAgent(ex); agent != "" {
		m.agent = agent
	}
}

func stepStatus(s godog.StepResultStatus) string {
	switch s {
	case godog.StepPassed:
		return statusPass
	case godog.StepFailed:
		return statusFail
	case godog.StepSkipped:
		return statusSkipped
	}
	return strings.ToUpper(s.String())
}

// scenarioStatus is the scenario's outcome from its steps, as the
// reports judge it.
func scenarioStatus(sc *scenarioRow) string {
	status := statusPass
	for _, st := range sc.steps {
		switch st.status {
		case statusPass, "":
		case statusSkipped:
			if status == statusPass {
				status = statusSkipped
			}
		default:
			return statusFail
		}
	}
	return status
}

// key handles a key press. Advancing the runner goes through the
// Stepper; everything else moves the cursor or a viewport.
func (m *model) key(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "q", "ctrl+c":
		m.stepper.Run()
		return m, tea.Quit
	case "?":
		m.help = !m.help
		return m, nil
	case "n", "enter", " ":
		if m.paused != nil {
			m.stepper.Next()
		}
		return m, nil
	case "s":
		m.stepper.NextScenario()
		return m, nil
	case "c":
		m.stepper.Run()
		return m, nil
	case "R":
		return m, m.refresh()
	case "left":
		m.switchTab(-1)
		return m, nil
	case "right":
		m.switchTab(1)
		return m, nil
	case "f":
		m.follow = true
		if st := m.paused; st != nil {
			m.jumpTo(st)
		} else if m.running != nil {
			m.jumpTo(m.running)
		}
		return m, nil
	case "tab":
		m.focus = m.nextPane(1)
		return m, nil
	case "shift+tab":
		m.focus = m.nextPane(-1)
		return m, nil
	}
	m.scroll(msg)
	return m, nil
}

// switchTab shows the next tab to the right, or to the left when dir is
// negative, wrapping round. The focus stays on the step pane when it was
// there and moves to the new tab's pane otherwise.
func (m *model) switchTab(dir int) {
	n := tab(len(tabNames))
	m.tab = (m.tab + tab(dir) + n) % n
	if m.focus != paneSteps {
		m.focus = m.panes()[1]
	}
}

// panes lists the panes on screen in tab order.
func (m *model) panes() []pane {
	switch m.tab {
	case tabState:
		return []pane{paneSteps, paneState}
	case tabDNS:
		return []pane{paneSteps, paneDNS}
	case tabTLog:
		return []pane{paneSteps, paneTLog, paneTLogEntry}
	}
	return []pane{paneSteps, paneExchanges, paneDetail}
}

func (m *model) nextPane(dir int) pane {
	panes := m.panes()
	for i, p := range panes {
		if p == m.focus {
			return panes[(i+dir+len(panes))%len(panes)]
		}
	}
	return panes[0]
}

// scroll moves within the focused pane: the cursor in the step pane,
// the selected exchange in the exchange pane, the text elsewhere.
func (m *model) scroll(msg tea.KeyMsg) {
	var vp *viewport.Model
	switch m.focus {
	case paneSteps:
		switch msg.String() {
		case "j", "down":
			m.follow = false
			m.move(1)
		case "k", "up":
			m.follow = false
			m.move(-1)
		case "g", "home":
			m.follow = false
			m.cursor = 0
			m.move(1)
			m.move(-1)
		case "G", "end":
			m.follow = false
			m.cursor = len(m.lines) - 1
			m.move(-1)
			m.move(1)
		case "pgdown":
			m.follow = false
			m.move(max(1, m.steps.Height-1))
		case "pgup":
			m.follow = false
			m.move(-max(1, m.steps.Height-1))
		}
		return
	case paneExchanges:
		n := len(m.selectedExchanges())
		switch msg.String() {
		case "j", "down":
			m.selected = min(n-1, m.selected+1)
		case "k", "up":
			m.selected = max(0, m.selected-1)
		case "g", "home":
			m.selected = 0
		case "G", "end":
			m.selected = max(0, n-1)
		}
		m.selected = max(0, m.selected)
		return
	case paneTLog:
		m.moveTLog(msg.String())
		return
	case paneDetail:
		vp = &m.detail
	case paneState:
		vp = &m.state
	case paneDNS:
		vp = &m.dns
	case paneTLogEntry:
		vp = &m.tlogEntry
	}
	switch msg.String() {
	case "j", "down":
		vp.ScrollDown(1)
	case "k", "up":
		vp.ScrollUp(1)
	case "pgdown", " ":
		vp.PageDown()
	case "pgup":
		vp.PageUp()
	case "g", "home":
		vp.GotoTop()
	case "G", "end":
		vp.GotoBottom()
	}
}
