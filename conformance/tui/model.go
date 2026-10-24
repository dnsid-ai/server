package tui

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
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

// stepRow is one step of a scenario and the exchanges it made, as
// indexes into the model's exchanges.
type stepRow struct {
	id, keyword, text string
	scenario          *scenarioRow
	status            string
	err               error
	exchanges         []int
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
)

// runFinished says godog's run returned with the exit code.
type runFinished struct{ status int }

// snapshotMsg carries a snapshot the state source took.
type snapshotMsg struct{ snap Snapshot }

// The statuses the panes show, PASS, FAIL and SKIPPED as the reports
// spell them.
const (
	statusRunning = "RUNNING"
	statusPass    = "PASS"
	statusFail    = "FAIL"
	statusSkipped = "SKIPPED"
)

// model is the TUI's state: the scenarios and their steps, the exchanges
// attributed to them, the last snapshot of the registry, and where the
// runner is paused.
type model struct {
	stepper *Stepper
	source  StateSource
	baseURL string

	scenarios  []*scenarioRow
	byScenario map[string]*scenarioRow
	bySteps    map[string]*stepRow
	lines      []line
	cursor     int
	follow     bool

	exchanges []Exchange
	selected  int
	agent     string

	snapshot   *Snapshot
	refreshing bool

	paused  *stepRow
	running *stepRow
	done    bool
	status  int

	focus     pane
	showState bool
	help      bool
	width     int
	height    int
	steps     viewport.Model
	exch      viewport.Model
	detail    viewport.Model
	state     viewport.Model
}

func newModel(stepper *Stepper, source StateSource, baseURL string, scenarios []*scenarioRow) *model {
	m := &model{stepper: stepper, source: source, baseURL: baseURL, follow: true, byScenario: map[string]*scenarioRow{}, bySteps: map[string]*stepRow{}}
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

// refresh takes a snapshot of the registry off the event loop.
func (m *model) refresh() tea.Cmd {
	if m.source == nil || m.refreshing {
		return nil
	}
	m.refreshing = true
	source, agent := m.source, m.agent
	return func() tea.Msg {
		return snapshotMsg{snap: source.Snapshot(context.Background(), agent)}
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
		return m, m.refresh()
	case StepFinished:
		st := m.step(msg.Scenario, msg.Step)
		st.status, st.err = stepStatus(msg.Status), msg.Err
		if m.running == st {
			m.running = nil
		}
	case ScenarioFinished:
		sc := m.scenario(msg.Scenario)
		sc.status, sc.err = scenarioStatus(sc), msg.Err
	case Exchange:
		m.record(msg)
	case runFinished:
		m.done, m.status, m.paused, m.running = true, msg.status, nil, nil
		return m, m.refresh()
	case snapshotMsg:
		snap := msg.snap
		m.snapshot, m.refreshing = &snap, false
	}
	return m, nil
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

// registeredAgent returns the name a 201 to the registration route gave
// the agent, "" for any other exchange.
func registeredAgent(ex Exchange) string {
	u, err := url.Parse(ex.URL)
	if err != nil || ex.Method != http.MethodPost || ex.Status != http.StatusCreated || !strings.HasSuffix(strings.TrimRight(u.Path, "/"), "/api/v1/agent") {
		return ""
	}
	var body struct {
		Domain string `json:"domain"`
	}
	_ = json.Unmarshal(ex.ResponseBody, &body)
	return body.Domain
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
	case "v":
		m.showState = !m.showState
		if m.showState {
			m.focus = paneState
		} else {
			m.focus = paneSteps
		}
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

// panes lists the panes on screen in tab order.
func (m *model) panes() []pane {
	if m.showState {
		return []pane{paneSteps, paneState}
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
	case paneDetail:
		vp = &m.detail
	case paneState:
		vp = &m.state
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
