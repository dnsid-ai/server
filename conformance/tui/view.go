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
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/charmbracelet/bubbles/viewport"
	"github.com/charmbracelet/lipgloss"
)

var (
	colourFrame   = lipgloss.Color("240")
	colourFocus   = lipgloss.Color("69")
	colourPass    = lipgloss.Color("34")
	colourFail    = lipgloss.Color("160")
	colourSkipped = lipgloss.Color("178")
	colourRunning = lipgloss.Color("39")
	colourMuted   = lipgloss.Color("245")

	styleTitle   = lipgloss.NewStyle().Bold(true)
	styleMuted   = lipgloss.NewStyle().Foreground(colourMuted)
	styleHeading = lipgloss.NewStyle().Bold(true).Foreground(colourFocus)
	styleCursor  = lipgloss.NewStyle().Reverse(true)
	styleKey     = lipgloss.NewStyle().Bold(true)
	styleChanged = lipgloss.NewStyle().Bold(true).Foreground(colourFocus)
)

// The order the record's tags are shown in: the draft's, then any other.
var tagOrder = []string{"v", "gi", "ku", "ek", "su", "lr", "sg", "cu", "fl", "ka"}

// layout sizes the panes to the terminal: a title line and a footer
// line, and between them the step pane on the left and, on the right, a
// line of tabs over the shown tab's panes, each a frame around a title
// line and a viewport.
func (m *model) layout() {
	body := max(m.height-2, 6)
	left := min(max(m.width*2/5, 30), 64)
	if left > m.width-20 {
		left = m.width / 2
	}
	right := m.width - left
	m.steps = sized(m.steps, left-2, body-3)
	tabbed := body - 1
	m.state = sized(m.state, right-2, tabbed-3)
	m.dns = sized(m.dns, right-2, tabbed-3)
	exchHeight := min(max(len(m.selectedExchanges())+3, 5), tabbed/3)
	m.exch = sized(m.exch, right-2, exchHeight-3)
	m.detail = sized(m.detail, right-2, tabbed-exchHeight-3)
}

func sized(vp viewport.Model, w, h int) viewport.Model {
	vp.Width, vp.Height = max(w, 1), max(h, 1)
	return vp
}

func (m *model) View() string {
	if m.width == 0 {
		return "starting…"
	}
	m.layout()
	stepsPane := frame("steps", m.stepsView(), m.steps, m.focus == paneSteps)
	var right string
	switch {
	case m.help:
		right = frame("keys", m.helpView(), m.state, true)
	case m.tab == tabState:
		m.state.SetContent(m.stateView())
		right = frame("server state", m.state.View(), m.state, m.focus == paneState)
	case m.tab == tabDNS:
		m.dns.SetContent(m.dnsView())
		right = frame("DNS records", m.dns.View(), m.dns, m.focus == paneDNS)
	default:
		exch := frame("exchanges", m.exchangesView(), m.exch, m.focus == paneExchanges)
		m.detail.SetContent(m.detailView())
		detail := frame("exchange", m.detail.View(), m.detail, m.focus == paneDetail)
		right = lipgloss.JoinVertical(lipgloss.Left, exch, detail)
	}
	right = lipgloss.JoinVertical(lipgloss.Left, m.tabsView(m.state.Width+2), right)
	return lipgloss.JoinVertical(lipgloss.Left, m.titleView(), lipgloss.JoinHorizontal(lipgloss.Top, stepsPane, right), m.footerView())
}

// tabsView renders the line of tabs over the right-hand panes, the shown
// one highlighted.
func (m *model) tabsView(width int) string {
	names := make([]string, len(tabNames))
	for i, name := range tabNames {
		if tab(i) == m.tab {
			names[i] = styleHeading.Render("[" + name + "]")
		} else {
			names[i] = styleMuted.Render(" " + name + " ")
		}
	}
	return lipgloss.NewStyle().Width(width).MaxWidth(width).Render(" " + strings.Join(names, " "))
}

// frame frames content under a title at the viewport's size, the frame
// coloured when focused.
func frame(title, content string, vp viewport.Model, focused bool) string {
	colour := colourFrame
	if focused {
		colour = colourFocus
	}
	return lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(colour).Width(vp.Width).Height(vp.Height + 1).MaxHeight(vp.Height + 3).Render(styleHeading.Render(title) + "\n" + content)
}

func (m *model) titleView() string {
	var parts []string
	parts = append(parts, styleTitle.Render("dnsid-conformance"), m.baseURL)
	if m.agent != "" {
		parts = append(parts, "agent "+m.agent)
	}
	done, total := 0, len(m.scenarios)
	for _, sc := range m.scenarios {
		if sc.status != "" && sc.status != statusRunning {
			done++
		}
	}
	parts = append(parts, fmt.Sprintf("%d/%d scenarios", done, total))
	switch {
	case m.done:
		parts = append(parts, fmt.Sprintf("finished, exit %d, q to leave", m.status))
	case m.paused != nil:
		parts = append(parts, lipgloss.NewStyle().Foreground(colourSkipped).Render("paused before: "+m.paused.keyword+" "+m.paused.text))
	case m.running != nil:
		parts = append(parts, lipgloss.NewStyle().Foreground(colourRunning).Render("running"))
	default:
		parts = append(parts, styleMuted.Render("waiting for the runner"))
	}
	return truncate(strings.Join(parts, styleMuted.Render("  ·  ")), m.width)
}

func (m *model) footerView() string {
	keys := []string{"n next step", "s next scenario", "c continue", "←/→ tab", "R refresh", "tab pane", "j/k move", "? keys", "q quit"}
	for i, k := range keys {
		key, rest, _ := strings.Cut(k, " ")
		keys[i] = styleKey.Render(key) + " " + styleMuted.Render(rest)
	}
	return truncate(strings.Join(keys, "  "), m.width)
}

func (m *model) helpView() string {
	return strings.Join([]string{
		"n, enter, space  run the step the runner is paused before",
		"s                run to the first step of the next scenario",
		"c                run to the end without pausing",
		"q, ctrl+c        leave; the run finishes without pausing and prints its report",
		"",
		"left, right      switch the right-hand tab: exchanges, server state, DNS records",
		"R                read the server's state again (it is read after each step)",
		"tab, shift+tab   move between panes",
		"j, k, up, down, pgup, pgdn, g, G  move in the focused pane",
		"f                follow the running step again after moving the cursor",
		"?                close this",
		"",
		"The step pane lists every scenario of the run, with the agent's status",
		"after each step that ran, marked where it changed. The exchanges tab lists",
		"the requests the selected step sent, and one of them in full. The server",
		"state tab shows the server's state after the selected step, or the latest:",
		"health, version, the agent's status, the documents it names (ku, ek, su,",
		"lr), the record route and the signature route, read through HTTP, with the",
		"signed record's sg checked against ek. The DNS records tab shows what the",
		"--resolver serves for the agent at the same moment: the _dnsid TXT record,",
		"compared with the one the registry signed, and the A, AAAA and CNAME at",
		"the agent's name.",
	}, "\n")
}

// stepsView renders the step pane with the cursor line visible. A step
// that has run shows the agent's status after it in a right-hand
// column, marked where it differs from the step before.
func (m *model) stepsView() string {
	width := m.steps.Width
	rows := make([]string, len(m.lines))
	for i, l := range m.lines {
		mark, status := " ", ""
		switch {
		case l.step != nil:
			mark, status = statusMark(l.step.status), l.step.status
		case l.scenario != nil:
			mark, status = statusMark(l.scenario.status), l.scenario.status
		}
		if l.step != nil && l.step == m.paused {
			mark = lipgloss.NewStyle().Foreground(colourSkipped).Render("‖")
		}
		plainText := strings.Repeat("  ", l.indent) + l.text
		text := plainText
		if l.scenario == nil {
			text = styleHeading.Render(text)
		}
		row := mark + " " + text
		if status != "" && l.step == nil {
			row += " " + statusStyle(status).Render(status)
		}
		plainRow := mark + " " + plainText
		if col, changed := m.statusColumn(l.step); col != "" {
			style := styleMuted
			if changed {
				style = styleChanged
			}
			row = columns(row, style.Render(col), width)
			plainRow = columns(plainRow, col, width)
		}
		row = truncate(row, width)
		if i == m.cursor {
			row = styleCursor.Render(truncate(plainRow, width))
		}
		rows[i] = row
	}
	m.steps.SetContent(strings.Join(rows, "\n"))
	if m.cursor < m.steps.YOffset {
		m.steps.SetYOffset(m.cursor)
	} else if m.cursor >= m.steps.YOffset+m.steps.Height {
		m.steps.SetYOffset(m.cursor - m.steps.Height + 1)
	}
	return m.steps.View()
}

// statusColumn is the agent's status after the step for the step pane's
// right-hand column, and whether it differs from the step before. The
// agent is named when it is not the one the step before was read for.
func (m *model) statusColumn(st *stepRow) (text string, changed bool) {
	if st == nil || st.snapshot == nil || st.snapshot.Status == "" {
		return "", false
	}
	snap := st.snapshot
	agent, status, _ := m.statusBefore(st)
	text = snap.Status
	if agent != snap.Agent {
		text = snap.Agent + " " + text
	}
	return text, status != snap.Status || agent != snap.Agent
}

// columns lays right at the right edge of width, cutting left to fit
// with two cells between.
func columns(left, right string, width int) string {
	avail := width - lipgloss.Width(right) - 2
	if avail < 8 {
		return left
	}
	left = truncate(left, avail)
	return left + strings.Repeat(" ", avail-lipgloss.Width(left)+2) + right
}

func statusMark(status string) string {
	switch status {
	case statusPass:
		return statusStyle(status).Render("✓")
	case statusFail:
		return statusStyle(status).Render("✗")
	case statusSkipped:
		return statusStyle(status).Render("-")
	case statusRunning:
		return statusStyle(status).Render("▶")
	case "":
		return styleMuted.Render("·")
	}
	return statusStyle(status).Render("!")
}

func statusStyle(status string) lipgloss.Style {
	switch status {
	case statusPass:
		return lipgloss.NewStyle().Foreground(colourPass)
	case statusSkipped:
		return lipgloss.NewStyle().Foreground(colourSkipped)
	case statusRunning:
		return lipgloss.NewStyle().Foreground(colourRunning)
	case "":
		return styleMuted
	}
	return lipgloss.NewStyle().Foreground(colourFail)
}

// exchangesView lists the selected step's exchanges, one per line, with
// the selected one marked.
func (m *model) exchangesView() string {
	idx := m.selectedExchanges()
	if len(idx) == 0 {
		return styleMuted.Render("no requests yet")
	}
	rows := make([]string, 0, len(idx))
	for i, n := range idx {
		ex := m.exchanges[n]
		result := fmt.Sprintf("%d", ex.Status)
		if ex.Err != nil {
			result = "error"
		}
		row := fmt.Sprintf("#%-3d %-4s %s  %s  %s", ex.Seq, ex.Method, requestLine(ex), statusStyle(httpStatusClass(ex)).Render(result), styleMuted.Render(ex.Duration.Round(100_000).String()))
		row = truncate(row, m.exch.Width)
		if i == m.selected {
			row = styleCursor.Render(row)
		}
		rows = append(rows, row)
	}
	m.exch.SetContent(strings.Join(rows, "\n"))
	if m.selected < m.exch.YOffset {
		m.exch.SetYOffset(m.selected)
	} else if m.selected >= m.exch.YOffset+m.exch.Height {
		m.exch.SetYOffset(m.selected - m.exch.Height + 1)
	}
	return m.exch.View()
}

// requestLine is the request as the exchange list names it: the path,
// with the Host header when the request carried one.
func requestLine(ex Exchange) string {
	s := ex.URL
	if i := strings.Index(s, "://"); i >= 0 {
		if j := strings.Index(s[i+3:], "/"); j >= 0 {
			s = s[i+3+j:]
		}
	}
	if ex.Host != "" {
		s += "  Host: " + ex.Host
	}
	return s
}

// httpStatusClass maps an exchange to a status colour: PASS for 2xx,
// SKIPPED for 3xx and 4xx, FAIL for 5xx or a transport failure.
func httpStatusClass(ex Exchange) string {
	switch {
	case ex.Err != nil || ex.Status >= 500:
		return statusFail
	case ex.Status >= 300:
		return statusSkipped
	}
	return statusPass
}

// detailView renders the selected exchange in full.
func (m *model) detailView() string {
	idx := m.selectedExchanges()
	if len(idx) == 0 || m.selected >= len(idx) {
		if st := m.selectedStep(); st != nil && st.err != nil {
			return wrap(lipgloss.NewStyle().Foreground(colourFail).Render(st.err.Error()), m.detail.Width)
		}
		return styleMuted.Render("select a step with requests")
	}
	ex := m.exchanges[idx[m.selected]]
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s %s\n", styleTitle.Render(fmt.Sprintf("#%d", ex.Seq)), ex.Method, ex.URL)
	if st, ok := m.bySteps[ex.StepID]; ok {
		fmt.Fprintf(&b, "%s %s %s\n", styleMuted.Render("step:"), st.keyword, st.text)
	}
	b.WriteString("\n" + styleHeading.Render("request") + "\n")
	if ex.Host != "" {
		fmt.Fprintf(&b, "Host: %s\n", ex.Host)
	}
	b.WriteString(headerLines(ex.RequestHeader))
	if len(ex.RequestBody) > 0 {
		b.WriteString("\n" + pretty(ex.RequestBody) + "\n")
	}
	b.WriteString("\n" + styleHeading.Render("response") + "\n")
	if ex.Err != nil {
		b.WriteString(lipgloss.NewStyle().Foreground(colourFail).Render(ex.Err.Error()) + "\n")
	}
	if ex.Status != 0 {
		fmt.Fprintf(&b, "%s %s\n", statusStyle(httpStatusClass(ex)).Render(fmt.Sprintf("HTTP %d", ex.Status)), http.StatusText(ex.Status))
		b.WriteString(headerLines(ex.ResponseHeader))
		b.WriteString("\n" + pretty(ex.ResponseBody) + "\n")
	}
	if st, ok := m.bySteps[ex.StepID]; ok && st.err != nil {
		b.WriteString("\n" + styleHeading.Render("step outcome") + "\n" + lipgloss.NewStyle().Foreground(colourFail).Render(st.err.Error()) + "\n")
	}
	return wrap(b.String(), m.detail.Width)
}

// stateView renders a snapshot: whose it is, the record's tags, then
// each endpoint with its answer.
func (m *model) stateView() string {
	var b strings.Builder
	snap, after := m.shown()
	if snap == nil {
		if m.refreshing {
			return styleMuted.Render("reading the server's state…")
		}
		return styleMuted.Render("no snapshot yet: R reads the server's state")
	}
	if after != nil {
		fmt.Fprintf(&b, "%s %s %s\n", styleMuted.Render("after"), after.keyword, after.text)
	} else {
		b.WriteString(styleMuted.Render("before any step ran") + "\n")
	}
	agent := snap.Agent
	if agent == "" {
		agent = styleMuted.Render("none registered yet")
	}
	fmt.Fprintf(&b, "%s %s", styleMuted.Render("agent"), agent)
	if snap.Status != "" {
		fmt.Fprintf(&b, "   %s %s", styleMuted.Render("status"), styleKey.Render(snap.Status))
	}
	fmt.Fprintf(&b, "   %s %s", styleMuted.Render("read at"), snap.Taken.Format("15:04:05"))
	if m.refreshing && snap == m.snapshot {
		b.WriteString(styleMuted.Render("   reading again…"))
	}
	b.WriteString("\n\n")
	if snap.Record != nil {
		b.WriteString(styleHeading.Render("_dnsid record") + "\n")
		if snap.Record.Err != nil {
			b.WriteString(lipgloss.NewStyle().Foreground(colourFail).Render("dnsid-go could not parse it: "+snap.Record.Err.Error()) + "\n")
		}
		for _, tag := range orderedTags(snap.Record.Tags) {
			fmt.Fprintf(&b, "  %-3s %s\n", styleKey.Render(tag), snap.Record.Tags[tag])
		}
		fmt.Fprintf(&b, "  %s %s\n\n", styleMuted.Render("TXT"), snap.Record.TXT)
	}
	if snap.Signed != nil {
		b.WriteString(signedRecordView(snap.Signed))
	}
	b.WriteString(styleHeading.Render("endpoints") + "\n")
	for _, ep := range snap.Endpoints {
		b.WriteString(endpointView(ep))
	}
	return wrap(b.String(), m.state.Width)
}

// dnsView renders a snapshot's DNS section: whose it is, then the four
// lookups with their answers and whether the TXT is the signed record.
func (m *model) dnsView() string {
	if m.resolver == "" {
		return styleMuted.Render("no --resolver: the DNS records are not read")
	}
	var b strings.Builder
	snap, after := m.shown()
	if snap == nil {
		if m.refreshing {
			return styleMuted.Render("reading the server's state…")
		}
		return styleMuted.Render("no snapshot yet: R reads the server's state")
	}
	if after != nil {
		fmt.Fprintf(&b, "%s %s %s\n", styleMuted.Render("after"), after.keyword, after.text)
	} else {
		b.WriteString(styleMuted.Render("before any step ran") + "\n")
	}
	if snap.DNS == nil {
		b.WriteString(styleMuted.Render("no agent registered yet: nothing to look up") + "\n")
		return wrap(b.String(), m.dns.Width)
	}
	d := snap.DNS
	fmt.Fprintf(&b, "%s %s   %s %s   %s %s", styleMuted.Render("agent"), snap.Agent, styleMuted.Render("resolver"), d.Resolver, styleMuted.Render("read at"), d.Taken.Format("15:04:05"))
	if m.refreshing && snap == m.snapshot {
		b.WriteString(styleMuted.Render("   reading again…"))
	}
	b.WriteString("\n\n")
	verdict := styleMuted.Render("nothing to compare: the signature route answered no record")
	switch {
	case snap.Signed == nil:
	case d.TXTMatchesSigned:
		verdict = lipgloss.NewStyle().Foreground(colourPass).Render("matches the record the registry signed")
	case len(d.TXT.Records) == 0:
		verdict = lipgloss.NewStyle().Foreground(colourFail).Render("the registry signed a record; none is served")
	default:
		verdict = lipgloss.NewStyle().Foreground(colourFail).Render("differs from the record the registry signed")
	}
	b.WriteString(lookupView(d.TXT, verdict))
	b.WriteString(lookupView(d.A, ""))
	b.WriteString(lookupView(d.AAAA, ""))
	b.WriteString(lookupView(d.CNAME, ""))
	return wrap(b.String(), m.dns.Width)
}

// lookupView renders one lookup: its name and type, the outcome and the
// note after it, then each record on its own line.
func lookupView(l Lookup, note string) string {
	var b strings.Builder
	outcome := lipgloss.NewStyle().Foreground(colourPass).Render(fmt.Sprintf("%d record(s)", len(l.Records)))
	switch {
	case l.Err != nil:
		outcome = lipgloss.NewStyle().Foreground(colourFail).Render(l.Err.Error())
	case l.NotFound:
		outcome = styleMuted.Render("no record")
	case len(l.Records) == 1:
		outcome = lipgloss.NewStyle().Foreground(colourPass).Render("1 record")
	}
	fmt.Fprintf(&b, "%s %s  %s", styleKey.Render(l.Name), styleKey.Render(fmt.Sprintf("%-5s", l.Type)), outcome)
	if note != "" {
		b.WriteString("  " + note)
	}
	b.WriteString("\n")
	for _, r := range l.Records {
		b.WriteString("    " + r + "\n")
	}
	b.WriteString("\n")
	return b.String()
}

// signedRecordView renders the TXT record the signature route answered:
// its owner name and TTL, its sg and whether it verifies, and the value.
func signedRecordView(signed *SignedRecord) string {
	var b strings.Builder
	b.WriteString(styleHeading.Render("signed TXT record") + "\n")
	if signed.Name != "" {
		fmt.Fprintf(&b, "  %s %s   %s %d\n", styleMuted.Render("name"), signed.Name, styleMuted.Render("TTL"), signed.TTL)
	}
	if sg, ok := signed.Tags["sg"]; ok {
		verdict := lipgloss.NewStyle().Foreground(colourPass).Render("verifies against ek")
		if signed.Err != nil {
			verdict = lipgloss.NewStyle().Foreground(colourFail).Render(signed.Err.Error())
		}
		fmt.Fprintf(&b, "  %-3s %s  %s\n", styleKey.Render("sg"), sg, verdict)
	} else if signed.Err != nil {
		b.WriteString("  " + lipgloss.NewStyle().Foreground(colourFail).Render(signed.Err.Error()) + "\n")
	}
	if signed.Value != "" {
		fmt.Fprintf(&b, "  %s %s\n", styleMuted.Render("TXT"), signed.Value)
	}
	b.WriteString("\n")
	return b.String()
}

func endpointView(ep Endpoint) string {
	var b strings.Builder
	result := fmt.Sprintf("HTTP %d", ep.Status)
	class := statusPass
	switch {
	case ep.Err != nil:
		result, class = ep.Err.Error(), statusFail
	case ep.Status >= 500:
		class = statusFail
	case ep.Status >= 300:
		class = statusSkipped
	}
	fmt.Fprintf(&b, "%s %s %s  %s", styleKey.Render(fmt.Sprintf("%-8s", ep.Name)), ep.Method, ep.URL, statusStyle(class).Render(result))
	if ct := ep.Header.Get("Content-Type"); ct != "" {
		b.WriteString("  " + styleMuted.Render(ct))
	}
	b.WriteString("\n")
	if len(ep.Body) > 0 {
		b.WriteString(indent(pretty(ep.Body), "    ") + "\n")
	}
	b.WriteString("\n")
	return b.String()
}

// orderedTags lists the record's tag names in the draft's order, then
// any other alphabetically.
func orderedTags(tags map[string]string) []string {
	var out []string
	seen := map[string]bool{}
	for _, t := range tagOrder {
		if _, ok := tags[t]; ok {
			out = append(out, t)
			seen[t] = true
		}
	}
	var rest []string
	for t := range tags {
		if !seen[t] {
			rest = append(rest, t)
		}
	}
	sort.Strings(rest)
	return append(out, rest...)
}

func headerLines(h http.Header) string {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		for _, v := range h[k] {
			fmt.Fprintf(&b, "%s: %s\n", k, v)
		}
	}
	return b.String()
}

// pretty renders a body: indented when it is JSON, as it is when it is
// text, and by size otherwise.
func pretty(body []byte) string {
	if len(body) == 0 {
		return styleMuted.Render("(empty body)")
	}
	if json.Valid(body) {
		var out bytes.Buffer
		if err := json.Indent(&out, body, "", "  "); err == nil {
			return strings.TrimRight(out.String(), "\n")
		}
	}
	if utf8.Valid(body) {
		return strings.TrimRight(string(body), "\n")
	}
	return styleMuted.Render(fmt.Sprintf("(%d bytes, not text)", len(body)))
}

func indent(s, prefix string) string {
	return prefix + strings.ReplaceAll(s, "\n", "\n"+prefix)
}

// truncate cuts a rendered line to width cells.
func truncate(s string, width int) string {
	return lipgloss.NewStyle().MaxWidth(width).Render(s)
}

// wrap breaks every line of s longer than width into lines of at most
// width cells, so a viewport counts them as the terminal shows them.
func wrap(s string, width int) string {
	if width <= 0 {
		return s
	}
	var out []string
	for _, l := range strings.Split(s, "\n") {
		for lipgloss.Width(l) > width {
			cut := width
			for cut > 0 && !utf8.RuneStart(l[cut]) {
				cut--
			}
			out = append(out, l[:cut])
			l = l[cut:]
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n")
}
