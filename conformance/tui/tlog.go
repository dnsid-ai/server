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
	"slices"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/viewport"
	"github.com/charmbracelet/lipgloss"
)

// tlogPick is the entry selected in the tlog tab, by its index and the
// section it was picked in: the agent's entries or the whole log's. It
// survives the shown snapshot changing; ok is false until one is picked.
type tlogPick struct {
	agent bool
	index uint64
	ok    bool
}

// tlogRow is one selectable line of the tlog tab.
type tlogRow struct {
	entry TLogEntry
	agent bool
}

// tlogRows lists the shown snapshot's entries in the order the tab shows
// them: the agent's in log order, then every entry newest first.
func (m *model) tlogRows() []tlogRow {
	snap, _ := m.shown()
	if snap == nil || snap.TLog == nil || snap.TLog.Err != nil {
		return nil
	}
	var rows []tlogRow
	if snap.Agent != "" {
		for _, e := range snap.TLog.Entries {
			if e.FQDN == snap.Agent {
				rows = append(rows, tlogRow{entry: e, agent: true})
			}
		}
	}
	for i := len(snap.TLog.Entries) - 1; i >= 0; i-- {
		rows = append(rows, tlogRow{entry: snap.TLog.Entries[i]})
	}
	return rows
}

// tlogCursor is the position of the picked row, or, when none is picked
// or the shown snapshot lacks it, of the agent's latest entry, else the
// newest entry. -1 when there are no rows.
func (m *model) tlogCursor(rows []tlogRow) int {
	if m.tlogPick.ok {
		for i, r := range rows {
			if r.agent == m.tlogPick.agent && r.entry.Index == m.tlogPick.index {
				return i
			}
		}
	}
	last := -1
	for i, r := range rows {
		if !r.agent {
			break
		}
		last = i
	}
	if last >= 0 {
		return last
	}
	if len(rows) == 0 {
		return -1
	}
	return 0
}

// pickedTLogEntry is the entry the tlog tab's entry pane decodes.
func (m *model) pickedTLogEntry() (TLogEntry, bool) {
	rows := m.tlogRows()
	i := m.tlogCursor(rows)
	if i < 0 {
		return TLogEntry{}, false
	}
	return rows[i].entry, true
}

// moveTLog moves the tlog tab's pick by a key: j, k, up, down, page up
// and down, g and G.
func (m *model) moveTLog(key string) {
	rows := m.tlogRows()
	i := m.tlogCursor(rows)
	if i < 0 {
		return
	}
	page := max(m.tlog.Height-1, 1)
	switch key {
	case "j", "down":
		i++
	case "k", "up":
		i--
	case "pgdown":
		i += page
	case "pgup":
		i -= page
	case "g", "home":
		i = 0
	case "G", "end":
		i = len(rows) - 1
	}
	i = min(max(i, 0), len(rows)-1)
	r := rows[i]
	if !m.tlogPick.ok || r.agent != m.tlogPick.agent || r.entry.Index != m.tlogPick.index {
		m.tlogEntry.GotoTop()
	}
	m.tlogPick = tlogPick{agent: r.agent, index: r.entry.Index, ok: true}
}

// follow scrolls vp so that line is in view.
func follow(vp *viewport.Model, line int) {
	if line < 0 {
		return
	}
	if line < vp.YOffset {
		vp.SetYOffset(line)
	} else if line >= vp.YOffset+vp.Height {
		vp.SetYOffset(line - vp.Height + 1)
	}
}

// tlogView renders the tlog tab's list for the shown snapshot, and the
// line the picked row is on: the checkpoint, the agent's entries in log
// order, then every entry newest first, those not in the log at the step
// before marked new.
func (m *model) tlogView() (string, int) {
	var lines []string
	snap, after := m.shown()
	if snap == nil {
		if m.refreshing {
			return styleMuted.Render("reading the server's state…"), -1
		}
		return styleMuted.Render("no snapshot yet: R reads the server's state"), -1
	}
	if after != nil {
		lines = append(lines, fmt.Sprintf("%s %s %s", styleMuted.Render("after"), after.keyword, after.text))
	} else {
		lines = append(lines, styleMuted.Render("before any step ran"))
	}
	l := snap.TLog
	switch {
	case l == nil:
		lines = append(lines, styleMuted.Render("no agent's status has named a log yet"))
		return m.fit(lines), -1
	case l.Err != nil:
		lines = append(lines, fail("the log could not be read: "+l.Err.Error()))
		return wrap(strings.Join(lines, "\n"), m.tlog.Width), -1
	}
	head := fmt.Sprintf("%s %s   %s %d   %s %d of %d   %s %s", styleMuted.Render("log"), l.Origin, styleMuted.Render("size"), l.Size, styleMuted.Render("witnesses"), l.Witnesses, l.Quorum, styleMuted.Render("read at"), snap.Taken.Format("15:04:05"))
	if m.refreshing && snap == m.snapshot {
		head += styleMuted.Render("   reading again…")
	}
	lines = append(lines, head)
	if l.CheckpointErr != nil {
		lines = append(lines, fail("checkpoint: "+l.CheckpointErr.Error()))
	} else {
		lines = append(lines, pass("checkpoint accepted, tiles reproduce its root"))
	}
	isNew := func(TLogEntry) bool { return false }
	if after != nil {
		if prev := m.snapshotBefore(after); prev != nil && prev.TLog != nil && prev.TLog.Err == nil {
			size := prev.TLog.Size
			isNew = func(e TLogEntry) bool { return e.Index >= size }
		}
	}
	rows := m.tlogRows()
	cursor := m.tlogCursor(rows)
	cursorLine := -1
	row := func(i int) string {
		r := rows[i]
		e := r.entry
		mark := lipgloss.NewStyle().Foreground(colourPass).Render("✓")
		if e.ReplayErr != nil {
			mark = lipgloss.NewStyle().Foreground(colourFail).Render("✗")
		}
		text := fmt.Sprintf("%5d  %-12s", e.Index, e.Type)
		if r.agent {
			text += fmt.Sprintf(" seq %d", e.Seq)
			if e.State != "" {
				text += "  → " + e.State
			}
		} else {
			text += " " + e.FQDN
		}
		if isNew(e) {
			text += "  new"
		}
		switch {
		case i == cursor:
			text = styleCursor.Render(text)
		case isNew(e):
			text = styleChanged.Render(text)
		}
		return mark + " " + text
	}
	i := 0
	if snap.Agent != "" {
		lines = append(lines, "", styleHeading.Render(snap.Agent+"'s entries"))
		if i >= len(rows) || !rows[i].agent {
			lines = append(lines, styleMuted.Render("none in the log yet"))
		}
		for ; i < len(rows) && rows[i].agent; i++ {
			if i == cursor {
				cursorLine = len(lines)
			}
			lines = append(lines, row(i))
		}
	}
	lines = append(lines, "", styleHeading.Render(fmt.Sprintf("every entry, newest first (%d)", len(l.Entries))))
	for ; i < len(rows); i++ {
		if i == cursor {
			cursorLine = len(lines)
		}
		lines = append(lines, row(i))
	}
	return m.fit(lines), cursorLine
}

// fit cuts each line to the tlog list's width, so a line is one row and
// the picked row's line number is where the viewport shows it.
func (m *model) fit(lines []string) string {
	for i, l := range lines {
		lines[i] = truncate(l, m.tlog.Width)
	}
	return strings.Join(lines, "\n")
}

// The order the entry pane lists an entry's members in; any other member
// follows in name order.
var entryFieldOrder = []string{
	"type", "fqdn", "gi", "ts", "seq", "stream_id", "lr", "log_origin",
	"prev_event_id", "prev_state_hash", "reason",
	"ek", "ku", "prev_thumb", "new_thumb", "new_ku",
	"sigs", "kind", "method", "v",
}

// tlogEntryView decodes the picked entry: the replay's verdict, then its
// members in entryFieldOrder with the timestamp as a time, each key as
// its kid and type, and each signature as its signer and kid, then the
// entry as logged.
func (m *model) tlogEntryView() string {
	e, ok := m.pickedTLogEntry()
	if !ok {
		return styleMuted.Render("no entry to decode")
	}
	field := func(k, v string) string { return fmt.Sprintf("%-16s %s", styleMuted.Render(k), v) }
	var lines []string
	if e.ReplayErr != nil {
		lines = append(lines, field("replay", fail(e.ReplayErr.Error())))
	} else {
		lines = append(lines,
			field("replay", pass("signatures and chain verify, state → "+e.State)),
			field("event id", e.EventID))
	}
	lines = append(lines, "")
	var members map[string]json.RawMessage
	if err := json.Unmarshal(e.Raw, &members); err != nil {
		lines = append(lines, fail("the entry is not a JSON object: "+err.Error()))
	} else {
		var rest []string
		for k := range members {
			if !slices.Contains(entryFieldOrder, k) {
				rest = append(rest, k)
			}
		}
		slices.Sort(rest)
		for _, k := range append(slices.Clone(entryFieldOrder), rest...) {
			if raw, ok := members[k]; ok {
				lines = append(lines, decodeMember(field, k, raw)...)
			}
		}
	}
	var pretty bytes.Buffer
	if json.Indent(&pretty, e.Raw, "", "  ") != nil {
		pretty.Reset()
		pretty.Write(e.Raw)
	}
	lines = append(lines, "", styleHeading.Render("as logged"), pretty.String())
	return wrap(strings.Join(lines, "\n"), m.tlogEntry.Width)
}

// decodeMember renders one entry member as lines: ts as a time, a JWK as
// its kid, type and curve, sigs as one line per signer, a string bare,
// and anything else as JSON.
func decodeMember(field func(k, v string) string, k string, raw json.RawMessage) []string {
	var jwk struct {
		Kid string `json:"kid"`
		Kty string `json:"kty"`
		Crv string `json:"crv"`
	}
	switch {
	case k == "ts":
		var ts int64
		if json.Unmarshal(raw, &ts) == nil {
			return []string{field(k, fmt.Sprintf("%s (%d)", time.Unix(ts, 0).UTC().Format(time.RFC3339), ts))}
		}
	case k == "sigs":
		var sigs map[string]struct {
			Kid string `json:"kid"`
		}
		if json.Unmarshal(raw, &sigs) == nil {
			roles := make([]string, 0, len(sigs))
			for role := range sigs {
				roles = append(roles, role)
			}
			slices.Sort(roles)
			var out []string
			for i, role := range roles {
				label := ""
				if i == 0 {
					label = "sigs"
				}
				out = append(out, field(label, role+" signed with kid "+sigs[role].Kid))
			}
			return out
		}
	case json.Unmarshal(raw, &jwk) == nil && jwk.Kty != "":
		return []string{field(k, fmt.Sprintf("%s key, kid %s", strings.TrimSpace(jwk.Kty+" "+jwk.Crv), jwk.Kid))}
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return []string{field(k, s)}
	}
	return []string{field(k, string(raw))}
}
