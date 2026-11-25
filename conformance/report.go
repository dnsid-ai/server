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
	"path"
	"strings"

	"github.com/cucumber/godog"
)

// The report formats this package adds to godog's. Both are registered
// the way godog's own formatters are and render from the base formatter's
// store once the run is over; both show a scenario with skipped steps as
// SKIPPED, where godog's own summary counts it as passed.
//
//   - FormatPretty is one line per scenario under its suite and feature,
//     the scenarios that did not pass, and a one-line tally, for a person
//     at a terminal. godog's own pretty lists every step.
//   - FormatMarkdown is a tally, the scenarios that did not pass with the
//     step that stopped each, then one table per suite with a scenario per
//     row under a heading of the suite's counts, for a pull request or a
//     job summary.
//
// --format dnsid-pretty,dnsid-markdown:report.md writes both in one run.
const (
	FormatPretty   = "dnsid-pretty"
	FormatMarkdown = "dnsid-markdown"
)

func init() {
	godog.Format(FormatPretty, "One line per scenario under its suite, then the tally", newPretty)
	godog.Format(FormatMarkdown, "Markdown tables, one per suite, for a pull request", newMarkdown)
}

// row is one scenario as the reports show it.
type row struct {
	// suite is the directory of the feature's path; feature the feature's
	// name; name the scenario's tag, or its title when it has none, with
	// the first cell of its Examples row appended for a Scenario Outline,
	// whose rows share the tag.
	suite, feature, name, title string
	// status is PASS, FAIL, SKIPPED or, for a scenario the run never
	// reached under --stop-on-failure, NOT RUN; step and detail say what
	// stopped a FAIL.
	status, step, detail string
}

// rows reads every scenario of the run from the base formatter's store,
// in the order its feature file lists them, and tallies the statuses. The
// store's own order is by pickle ID as a string, which puts "100" before
// "99".
func rows(f *godog.BaseFmt) (out []row, tally map[string]int) {
	tally = map[string]int{}
	for _, feat := range f.Storage.MustGetFeatures() {
		// exampleCase returns the first cell of the Examples row a pickle
		// came from, which names the case by convention, and "" for a
		// plain scenario, whose pickle names one AST node rather than two.
		// It walks the document by field, so no import is needed for it.
		exampleCase := func(astNodeIDs []string) string {
			if len(astNodeIDs) < 2 {
				return ""
			}
			for _, child := range feat.Feature.Children {
				if child.Scenario == nil {
					continue
				}
				for _, examples := range child.Scenario.Examples {
					for _, row := range examples.TableBody {
						if row.Id == astNodeIDs[1] && len(row.Cells) > 0 {
							return row.Cells[0].Value
						}
					}
				}
			}
			return ""
		}
		for _, pickle := range feat.Pickles {
			r := row{suite: path.Base(path.Dir(feat.Uri)), feature: feat.Feature.Name, name: pickle.Name, title: pickle.Name, status: "PASS"}
			if len(pickle.Tags) > 0 {
				r.name = strings.TrimPrefix(pickle.Tags[0].Name, "@")
			}
			if c := exampleCase(pickle.AstNodeIds); c != "" {
				r.name += ": " + c
			}
			// godog loads every selected scenario before it runs any, and
			// --stop-on-failure leaves the later ones without step results.
			results := f.Storage.MustGetPickleStepResultsByPickleID(pickle.Id)
			if len(results) == 0 {
				r.status = "NOT RUN"
			}
		steps:
			for _, sr := range results {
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
					break steps
				}
			}
			tally[r.status]++
			out = append(out, r)
		}
	}
	return out, tally
}

// tallyLine renders the counts: "3 passed, 1 failed, 0 skipped", with
// "1 not run" added only when a scenario was not reached.
func tallyLine(tally map[string]int) string {
	s := fmt.Sprintf("%d passed, %d failed, %d skipped", tally["PASS"], tally["FAIL"], tally["SKIPPED"])
	if n := tally["NOT RUN"]; n > 0 {
		s += fmt.Sprintf(", %d not run", n)
	}
	return s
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
