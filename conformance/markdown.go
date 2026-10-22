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
	var b strings.Builder
	b.WriteString("# DNSid conformance report\n\n")
	fmt.Fprintf(&b, "%d scenarios: %d passed, %d failed, %d skipped\n\n", len(all), tally["PASS"], tally["FAIL"], tally["SKIPPED"])
	if missing := notPassed(all); len(missing) > 0 {
		b.WriteString("## Scenarios that did not pass\n\n| Suite | Feature | Scenario | Status | Step | Detail |\n|---|---|---|---|---|---|\n")
		for _, r := range missing {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n", r.suite, r.feature, cell(r.title), r.status, cell(r.step), cell(r.detail))
		}
		b.WriteString("\n")
	}
	suite := ""
	for _, r := range all {
		if r.suite != suite {
			suite = r.suite
			fmt.Fprintf(&b, "## Suite `%s`\n\n| Feature | Scenario | Status | Step | Detail |\n|---|---|---|---|---|\n", suite)
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", r.feature, cell(r.title), r.status, cell(r.step), cell(r.detail))
	}
	_, _ = io.WriteString(f.out, b.String())
}
