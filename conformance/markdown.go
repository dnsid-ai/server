package conformance

import (
	"fmt"
	"io"
	"path"
	"strings"

	"github.com/cucumber/godog"
)

// FormatMarkdown is the name of the Markdown report under --format. It
// is for a pull request or a job summary: a tally, the scenarios that
// did not pass first, then one table per suite with a scenario per row
// and the step that stopped it. --format pretty,markdown:report.md
// writes it to a file beside godog's terminal report.
const FormatMarkdown = "markdown"

func init() {
	godog.Format(FormatMarkdown, "Markdown tables, one per suite, for a pull request", newMarkdown)
}

// markdown renders the report from godog's store once the run is over.
// The base formatter records every feature, scenario and step result;
// this one only writes Summary.
type markdown struct {
	*godog.BaseFmt
	out io.Writer
}

func newMarkdown(suite string, out io.Writer) godog.Formatter {
	return &markdown{BaseFmt: godog.NewBaseFmt(suite, out), out: out}
}

// row is one scenario as the tables show it.
type row struct {
	suite, feature, scenario, status, step, detail string
}

// Summary writes the whole report.
func (f *markdown) Summary() {
	var rows []row
	tally := map[string]int{}
	for _, feat := range f.Storage.MustGetFeatures() {
		for _, pickle := range f.Storage.MustGetPickles(feat.Uri) {
			r := row{suite: path.Base(path.Dir(feat.Uri)), feature: feat.Feature.Name, scenario: pickle.Name, status: "PASS"}
			for _, sr := range f.Storage.MustGetPickleStepResultsByPickleID(pickle.Id) {
				if sr.Status == godog.StepPassed {
					continue
				}
				if sr.Status == godog.StepSkipped {
					if r.status == "PASS" {
						r.status = "SKIPPED"
					}
					continue
				}
				r.status, r.step = "FAIL", f.Storage.MustGetPickleStep(sr.PickleStepID).Text
				r.detail = sr.Status.String()
				if sr.Err != nil {
					r.detail = sr.Err.Error()
				}
				break
			}
			tally[r.status]++
			rows = append(rows, r)
		}
	}

	var b strings.Builder
	b.WriteString("# DNSid conformance report\n\n")
	fmt.Fprintf(&b, "%d scenarios: %d passed, %d failed, %d skipped\n\n", len(rows), tally["PASS"], tally["FAIL"], tally["SKIPPED"])
	var notPassed []row
	for _, r := range rows {
		if r.status != "PASS" {
			notPassed = append(notPassed, r)
		}
	}
	if len(notPassed) > 0 {
		b.WriteString("## Scenarios that did not pass\n\n| Suite | Feature | Scenario | Status | Step | Detail |\n|---|---|---|---|---|---|\n")
		for _, r := range notPassed {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n", r.suite, r.feature, cell(r.scenario), r.status, cell(r.step), cell(r.detail))
		}
		b.WriteString("\n")
	}
	suite := ""
	for _, r := range rows {
		if r.suite != suite {
			suite = r.suite
			fmt.Fprintf(&b, "## Suite `%s`\n\n| Feature | Scenario | Status | Step | Detail |\n|---|---|---|---|---|\n", suite)
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", r.feature, cell(r.scenario), r.status, cell(r.step), cell(r.detail))
	}
	_, _ = io.WriteString(f.out, b.String())
}

// cell makes text safe for one Markdown table cell: first line only,
// pipes escaped, a dash when empty.
func cell(s string) string {
	if s == "" {
		return "-"
	}
	s, _, _ = strings.Cut(s, "\n")
	return strings.ReplaceAll(s, "|", "\\|")
}
