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
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/dnsid-ai/server/conformance"
)

// ExploreOptions is what Explore needs from the command.
type ExploreOptions struct {
	// Target is the registry whose log is read.
	Target *conformance.Target
	// LogRef names the log; empty learns it from Agent's status, or the
	// first listed agent's.
	LogRef string
	// Agent is the FQDN the entry list starts filtered to; empty lists
	// every entry.
	Agent string
	// Stderr receives a failure to start.
	Stderr io.Writer
}

// Explore browses the target's transparency log at the terminal and
// returns 0 when the screen closes, or 1 when it could not start.
func Explore(o ExploreOptions) int {
	m := newExplorer(o.Target, o.LogRef, o.Agent)
	if _, err := tea.NewProgram(m, tea.WithAltScreen()).Run(); err != nil {
		fmt.Fprintln(o.Stderr, "dnsid-conformance:", err)
		return 1
	}
	return 0
}

type loadedMsg struct {
	lr   string
	view *conformance.LogView
	err  error
}

// explorer is the log explorer's bubbletea model.
type explorer struct {
	target *conformance.Target
	lr     string
	// agent is the --agent-fqdn the log is learned from when lr is empty.
	agent string
	view  *conformance.LogView
	err   error
	busy  bool

	// shown is the indices into view.Entries the filter lets through,
	// newest first; cursor is the selected position in it.
	shown  []int
	cursor int
	top    int
	filter string
	typing bool

	detail        viewport.Model
	detailFocused bool
	help          bool
	width, height int
}

func newExplorer(t *conformance.Target, lr, agent string) *explorer {
	return &explorer{target: t, lr: lr, agent: agent, filter: agent, busy: true, detail: viewport.New(1, 1)}
}

func (m *explorer) Init() tea.Cmd { return m.load() }

// load reads the log, learning its reference first when none was given.
func (m *explorer) load() tea.Cmd {
	t, lr, agent := m.target, m.lr, m.agent
	return func() tea.Msg {
		ctx := context.Background()
		if lr == "" {
			var err error
			if lr, err = conformance.LogRefFor(ctx, t, agent); err != nil {
				return loadedMsg{err: err}
			}
		}
		view, err := conformance.ReadLog(ctx, t, lr)
		return loadedMsg{lr: lr, view: view, err: err}
	}
}

func (m *explorer) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
	case loadedMsg:
		m.busy, m.err = false, msg.err
		if msg.err == nil {
			m.lr = msg.lr
			m.show(msg.view)
		}
	case tea.KeyMsg:
		if m.typing {
			return m, m.typeFilter(msg)
		}
		return m, m.key(msg)
	}
	return m, nil
}

func (m *explorer) typeFilter(msg tea.KeyMsg) tea.Cmd {
	switch msg.Type {
	case tea.KeyEnter:
		m.typing = false
	case tea.KeyEsc:
		m.typing, m.filter = false, ""
	case tea.KeyBackspace:
		if r := []rune(m.filter); len(r) > 0 {
			m.filter = string(r[:len(r)-1])
		}
	case tea.KeyRunes, tea.KeySpace:
		m.filter += string(msg.Runes)
	case tea.KeyCtrlC:
		return tea.Quit
	}
	m.show(m.view)
	return nil
}

func (m *explorer) key(msg tea.KeyMsg) tea.Cmd {
	switch msg.String() {
	case "q", "ctrl+c":
		return tea.Quit
	case "?":
		m.help = !m.help
	case "r":
		if !m.busy {
			m.busy = true
			return m.load()
		}
	case "/":
		m.typing = true
	case "esc":
		m.setFilter("")
	case "a":
		if e, ok := m.selected(); ok {
			m.setFilter(e.FQDN)
		}
	case "s":
		if e, ok := m.selected(); ok {
			m.setFilter(e.StreamID)
		}
	case "tab":
		m.detailFocused = !m.detailFocused
	default:
		if m.detailFocused {
			m.scrollDetail(msg.String())
		} else {
			m.moveKey(msg.String())
		}
	}
	return nil
}

func (m *explorer) setFilter(f string) {
	m.filter = f
	m.show(m.view)
}

// show lists view's entries whose type, FQDN or stream ID contains the
// filter, newest first, keeping the selected entry when it still shows.
func (m *explorer) show(view *conformance.LogView) {
	keep := -1
	if e, ok := m.selected(); ok {
		keep = int(e.Index)
	}
	m.view = view
	if view == nil {
		return
	}
	m.shown = m.shown[:0]
	for i := len(m.view.Entries) - 1; i >= 0; i-- {
		if matches(m.view.Entries[i], m.filter) {
			m.shown = append(m.shown, i)
		}
	}
	m.cursor, m.top = 0, 0
	for pos, i := range m.shown {
		if i == keep {
			m.cursor = pos
		}
	}
	m.detail.GotoTop()
}

func matches(e conformance.LogEntry, filter string) bool {
	if filter == "" {
		return true
	}
	f := strings.ToLower(filter)
	return strings.Contains(strings.ToLower(e.FQDN), f) || strings.Contains(strings.ToLower(e.Type), f) || strings.Contains(e.StreamID, filter)
}

func (m *explorer) selected() (conformance.LogEntry, bool) {
	if m.view == nil || m.cursor >= len(m.shown) {
		return conformance.LogEntry{}, false
	}
	return m.view.Entries[m.shown[m.cursor]], true
}

func (m *explorer) moveKey(k string) {
	page := max(m.listHeight()-1, 1)
	switch k {
	case "j", "down":
		m.moveTo(m.cursor + 1)
	case "k", "up":
		m.moveTo(m.cursor - 1)
	case "pgdown", " ":
		m.moveTo(m.cursor + page)
	case "pgup":
		m.moveTo(m.cursor - page)
	case "g", "home":
		m.moveTo(0)
	case "G", "end":
		m.moveTo(len(m.shown) - 1)
	}
}

func (m *explorer) moveTo(pos int) {
	pos = min(max(pos, 0), max(len(m.shown)-1, 0))
	if pos != m.cursor {
		m.detail.GotoTop()
	}
	m.cursor = pos
}

func (m *explorer) scrollDetail(k string) {
	switch k {
	case "j", "down":
		m.detail.ScrollDown(1)
	case "k", "up":
		m.detail.ScrollUp(1)
	case "pgdown", " ":
		m.detail.PageDown()
	case "pgup":
		m.detail.PageUp()
	case "g", "home":
		m.detail.GotoTop()
	case "G", "end":
		m.detail.GotoBottom()
	}
}

// checkpointLines is the height of the checkpoint pane's content.
const checkpointLines = 3

func (m *explorer) bodyHeight() int { return max(m.height-2-(checkpointLines+3), 4) }

func (m *explorer) listHeight() int { return m.bodyHeight() - 3 }

func (m *explorer) listWidth() int {
	return min(max(m.width*2/5, 36), 72)
}

func (m *explorer) View() string {
	if m.width == 0 {
		return "starting…"
	}
	title := styleTitle.Render("dnsid-conformance explore") + "  " + m.target.BaseURL
	if m.busy {
		title += "  " + lipgloss.NewStyle().Foreground(colourRunning).Render("reading the log…")
	}
	footer := styleMuted.Render("j/k move · / filter · a agent · s stream · esc clear · tab detail · r reload · ? keys · q quit")
	if m.typing {
		footer = styleKey.Render("filter: ") + m.filter + "█" + styleMuted.Render("  enter keep · esc clear")
	}
	if m.view == nil {
		body := styleMuted.Render("reading the log…")
		if m.err != nil {
			body = lipgloss.NewStyle().Foreground(colourFail).Render("✗ "+m.err.Error()) + "\n\n" + styleMuted.Render("r to retry, q to leave")
		}
		return lipgloss.JoinVertical(lipgloss.Left, title, lipgloss.NewStyle().Width(m.width).Height(m.height-2).Render(body), footer)
	}
	if m.err != nil {
		title += "  " + lipgloss.NewStyle().Foreground(colourFail).Render("✗ reload failed: "+m.err.Error())
	}
	full := viewport.New(m.width-2, checkpointLines)
	cp := frame("checkpoint", m.checkpointView(), full, false)

	left := m.listWidth()
	listVP := viewport.New(left-2, m.listHeight())
	listTitle := fmt.Sprintf("entries %d of %d", len(m.shown), len(m.view.Entries))
	if m.filter != "" {
		listTitle += " matching " + m.filter
	}
	list := frame(listTitle, m.listView(), listVP, !m.detailFocused)

	m.detail.Width, m.detail.Height = max(m.width-left-2, 1), max(m.listHeight(), 1)
	var right string
	if m.help {
		right = frame("keys", exploreHelp, m.detail, true)
	} else {
		m.detail.SetContent(m.detailView())
		title := "entry"
		if e, ok := m.selected(); ok {
			title = fmt.Sprintf("entry %d", e.Index)
		}
		right = frame(title, m.detail.View(), m.detail, m.detailFocused)
	}
	return lipgloss.JoinVertical(lipgloss.Left, title, cp, lipgloss.JoinHorizontal(lipgloss.Top, list, right), footer)
}

const exploreHelp = `j/k, ↑/↓   move through the entries, or scroll the entry with tab
g/G        first or last entry
pgup/pgdn  a page
/          filter by FQDN, type or stream ID
a          filter to the selected entry's agent
s          filter to the selected entry's stream
esc        clear the filter
tab        switch between the list and the entry
r          read the log again
?          this list
q          leave`

func (m *explorer) checkpointView() string {
	v := m.view
	cp := v.Checkpoint
	verdict := pass("accepted")
	if v.CheckpointErr != nil {
		verdict = fail(v.CheckpointErr.Error())
	}
	return strings.Join([]string{
		fmt.Sprintf("%s %s   %s %d   %s %x", styleMuted.Render("origin"), cp.Origin, styleMuted.Render("size"), cp.Size, styleMuted.Render("root"), cp.Hash),
		fmt.Sprintf("%s %d of %d   %s %s", styleMuted.Render("witnesses"), v.Witnesses, v.Quorum, styleMuted.Render("tiles"), pass("reproduce the root")),
		fmt.Sprintf("%s %s", styleMuted.Render("verdict"), verdict),
	}, "\n")
}

func pass(s string) string { return lipgloss.NewStyle().Foreground(colourPass).Render("✓ " + s) }
func fail(s string) string { return lipgloss.NewStyle().Foreground(colourFail).Render("✗ " + s) }

func (m *explorer) listView() string {
	h := m.listHeight()
	if m.cursor < m.top {
		m.top = m.cursor
	}
	if m.cursor >= m.top+h {
		m.top = m.cursor - h + 1
	}
	width := max(m.listWidth()-4, 10)
	var b strings.Builder
	for pos := m.top; pos < len(m.shown) && pos < m.top+h; pos++ {
		e := m.view.Entries[m.shown[pos]]
		mark := lipgloss.NewStyle().Foreground(colourPass).Render("✓")
		if e.ReplayErr != nil {
			mark = lipgloss.NewStyle().Foreground(colourFail).Render("✗")
		}
		row := truncate(fmt.Sprintf("%5d  %-12s %s", e.Index, e.Type, e.FQDN), width-2)
		if pos == m.cursor {
			row = styleCursor.Render(row)
		}
		b.WriteString(mark + " " + row + "\n")
	}
	if len(m.shown) == 0 {
		b.WriteString(styleMuted.Render("no entries match"))
	}
	return strings.TrimRight(b.String(), "\n")
}

func timeOf(e conformance.LogEntry) string {
	if e.Time.IsZero() {
		return ""
	}
	return e.Time.Format(time.RFC3339)
}

func (m *explorer) detailView() string {
	e, ok := m.selected()
	if !ok {
		return styleMuted.Render("no entry selected")
	}
	field := func(k, v string) string { return fmt.Sprintf("%-10s %s", styleMuted.Render(k), v) }
	lines := []string{
		field("type", e.Type),
		field("fqdn", e.FQDN),
		field("stream", e.StreamID),
		field("seq", fmt.Sprint(e.Seq)),
		field("time", timeOf(e)),
		field("signers", strings.Join(e.Signers, ", ")),
		"",
	}
	if e.ReplayErr != nil {
		lines = append(lines, field("replay", fail(e.ReplayErr.Error())))
	} else {
		h := e.Head
		lines = append(lines,
			field("replay", pass("signatures and chain verify")),
			field("state", h.State.Status),
			field("event id", h.EventID),
			field("entity", h.State.EntityThumb),
			field("op key", h.State.OperationalThumb))
	}
	var pretty bytes.Buffer
	if json.Indent(&pretty, e.Raw, "", "  ") != nil {
		pretty.Reset()
		pretty.Write(e.Raw)
	}
	lines = append(lines, "", styleHeading.Render("entry as logged"), pretty.String())
	return lipgloss.NewStyle().Width(m.detail.Width).Render(strings.Join(lines, "\n"))
}
