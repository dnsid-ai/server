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

package conformance

import (
	"fmt"
	"io"
	"strings"

	"github.com/cucumber/godog"
)

// markdown renders FormatMarkdown. The base formatter records every
// feature, scenario and step result; this one only writes Summary.
type markdown struct {
	*godog.BaseFmt
	out io.Writer
}

func newMarkdown(suite string, out io.Writer) godog.Formatter {
	return &markdown{BaseFmt: godog.NewBaseFmt(suite, out), out: out}
}

// Summary writes the whole report.
func (f *markdown) Summary() {
	all, tally := rows(f.BaseFmt)
	_, _ = io.WriteString(f.out, renderMarkdown(all, tally))
}

// renderMarkdown is the report: the tally, the scenarios that did not pass
// when there are any, then each suite's table under a heading of its counts.
func renderMarkdown(all []row, tally map[string]int) string {
	var b strings.Builder
	b.WriteString("# DNSid conformance report\n\n")
	fmt.Fprintf(&b, "%d scenarios: %s\n\n", len(all), tallyLine(tally))
	if missing := notPassed(all); len(missing) > 0 {
		b.WriteString("## Scenarios that did not pass\n\n| Suite | Feature | Scenario | Status | Step | Detail |\n|---|---|---|---|---|---|\n")
		for _, r := range missing {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n", r.suite, r.feature, cell(r.title), r.status, cell(r.step), cell(r.detail))
		}
		b.WriteString("\n")
	}
	for start := 0; start < len(all); {
		end := start
		for end < len(all) && all[end].suite == all[start].suite {
			end++
		}
		suite := all[start:end]
		fmt.Fprintf(&b, "## %s\n\n| Feature | Scenario | Status | Step | Detail |\n|---|---|---|---|---|\n", suiteLine(suite))
		for _, r := range suite {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", r.feature, cell(r.title), r.status, cell(r.step), cell(r.detail))
		}
		b.WriteString("\n")
		start = end
	}
	return b.String()
}

// suiteLine counts one suite's scenarios: "core: 42/42 passed", with each
// status other than PASS that occurred appended, as in
// "spec: 6/7 passed, 1 failed".
func suiteLine(suite []row) string {
	tally := map[string]int{}
	for _, r := range suite {
		tally[r.status]++
	}
	s := fmt.Sprintf("%s: %d/%d passed", suite[0].suite, tally["PASS"], len(suite))
	for _, st := range []struct{ status, word string }{{"FAIL", "failed"}, {"SKIPPED", "skipped"}, {"NOT RUN", "not run"}} {
		if n := tally[st.status]; n > 0 {
			s += fmt.Sprintf(", %d %s", n, st.word)
		}
	}
	return s
}
