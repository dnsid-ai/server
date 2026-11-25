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
	"github.com/cucumber/godog/colors"
)

// pretty renders FormatPretty. Colours are ANSI through godog's colors
// package, which godog strips under --no-colors.
type pretty struct {
	*godog.BaseFmt
	out io.Writer
}

func newPretty(suite string, out io.Writer) godog.Formatter {
	return &pretty{BaseFmt: godog.NewBaseFmt(suite, out), out: out}
}

// Summary writes the whole report: one line per scenario under its suite
// and feature, the scenarios that did not pass, and the tally.
func (f *pretty) Summary() {
	all, tally := rows(f.BaseFmt)
	width := 0
	for _, r := range all {
		width = max(width, len(r.name))
	}
	line := func(b *strings.Builder, indent string, r row) {
		fmt.Fprintf(b, "%s%-*s  %s", indent, width, r.name, status(r.status))
		if r.status == "FAIL" {
			fmt.Fprintf(b, "  %s: %s", colors.Black(strings.TrimSuffix(r.step, ":")), cell(r.detail))
		}
		b.WriteString("\n")
	}

	var b strings.Builder
	suite, feature := "", ""
	for _, r := range all {
		if r.suite != suite {
			if suite != "" {
				b.WriteString("\n")
			}
			suite, feature = r.suite, ""
			b.WriteString(colors.Bold(colors.White)(suite) + "\n")
		}
		if r.feature != feature {
			feature = r.feature
			fmt.Fprintf(&b, "  %s\n", feature)
		}
		line(&b, "    ", r)
	}
	if len(all) == 0 {
		b.WriteString(colors.Black("no scenarios") + "\n")
	}
	if missing := notPassed(all); len(missing) > 0 {
		b.WriteString("\n" + colors.Bold(colors.White)("scenarios that did not pass") + "\n")
		for _, r := range missing {
			line(&b, "  ", r)
		}
	}
	fmt.Fprintf(&b, "\n%s\n", tallyLine(tally))
	_, _ = io.WriteString(f.out, b.String())
}

// status paints a status: green PASS, red FAIL, yellow SKIPPED.
func status(s string) string {
	switch s {
	case "PASS":
		return colors.Green(s)
	case "FAIL":
		return colors.Red(s)
	default:
		return colors.Yellow(s)
	}
}
