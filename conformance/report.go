package conformance

import (
	"path"
	"strings"

	"github.com/cucumber/godog"
)

// The report formats this package adds to godog's. Both are registered
// the way godog's own formatters are and render from the base formatter's
// store once the run is over; both show a scenario with skipped steps as
// SKIPPED, where godog's own summary counts it as passed.
//
//   - FormatScenarios is one line per scenario under its suite and
//     feature, the scenarios that did not pass, and a one-line tally, for
//     a person at a terminal. godog's own pretty lists every step; its
//     name cannot be taken, since godog finds formatters first-match, so
//     the command offers this one as pretty and godog's as verbose.
//   - FormatMarkdown is a tally, the scenarios that did not pass first,
//     then one table per suite with a scenario per row and the step that
//     stopped it, for a pull request or a job summary.
const (
	FormatScenarios = "scenarios"
	FormatMarkdown  = "markdown"
)

func init() {
	godog.Format(FormatScenarios, "One line per scenario under its suite, then the tally", newPretty)
	godog.Format(FormatMarkdown, "Markdown tables, one per suite, for a pull request", newMarkdown)
}

// row is one scenario as the reports show it.
type row struct {
	// suite is the directory of the feature's path; feature the feature's
	// name; name the scenario's tag, or its title when it has none.
	suite, feature, name, title string
	// status is PASS, FAIL or SKIPPED; step and detail say what stopped a
	// FAIL.
	status, step, detail string
}

// rows reads every scenario of the run from the base formatter's store,
// in run order, and tallies the statuses.
func rows(f *godog.BaseFmt) (out []row, tally map[string]int) {
	tally = map[string]int{}
	for _, feat := range f.Storage.MustGetFeatures() {
		for _, pickle := range f.Storage.MustGetPickles(feat.Uri) {
			r := row{suite: path.Base(path.Dir(feat.Uri)), feature: feat.Feature.Name, name: pickle.Name, title: pickle.Name, status: "PASS"}
			if len(pickle.Tags) > 0 {
				r.name = strings.TrimPrefix(pickle.Tags[0].Name, "@")
			}
			for _, sr := range f.Storage.MustGetPickleStepResultsByPickleID(pickle.Id) {
				switch sr.Status {
				case godog.StepPassed:
				case godog.StepSkipped:
					if r.status == "PASS" {
						r.status = "SKIPPED"
					}
				default:
					r.status, r.step, r.detail = "FAIL", f.Storage.MustGetPickleStep(sr.PickleStepID).Text, sr.Status.String()
					if sr.Err != nil {
						r.detail = sr.Err.Error()
					}
				}
				if r.status == "FAIL" {
					break
				}
			}
			tally[r.status]++
			out = append(out, r)
		}
	}
	return out, tally
}

// notPassed filters the rows that did not PASS.
func notPassed(all []row) []row {
	var out []row
	for _, r := range all {
		if r.status != "PASS" {
			out = append(out, r)
		}
	}
	return out
}

// cell makes text safe for one Markdown table cell and one terminal
// line: first line only, pipes escaped, a dash when empty.
func cell(s string) string {
	if s == "" {
		return "-"
	}
	s, _, _ = strings.Cut(s, "\n")
	return strings.ReplaceAll(s, "|", "\\|")
}
