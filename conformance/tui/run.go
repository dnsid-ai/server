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
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/cucumber/godog"
	"github.com/cucumber/godog/colors"

	"github.com/dnsid-ai/server/conformance"
)

// Options is what Run needs from the command.
type Options struct {
	// Godog is the run as the command assembled it. Its Output is
	// replaced while the TUI is on screen and written to Stdout after it
	// has closed, and its Concurrency is 1, since stepping is sequential.
	Godog godog.Options
	// Target is the registry under test. Its HTTPClient is replaced with
	// one that records every exchange.
	Target *conformance.Target
	// Steps is the ScenarioInitializer that binds the sentences, which
	// Run attaches the Stepper beside.
	Steps func(*godog.ScenarioContext)
	// Stdout receives godog's report after the TUI; Stderr the TUI's own
	// failure. Nil means os.Stdout and os.Stderr.
	Stdout, Stderr io.Writer
	// Input and Output are the terminal. Nil means os.Stdin and os.Stdout.
	Input  io.Reader
	Output io.Writer
}

// exitUsage is godog's exit code for options it cannot use.
const exitUsage = 2

// Run steps through the run at the terminal and returns godog's exit
// code: 0 when every scenario passed, 1 when one failed, 2 when the
// options could not be used. Leaving the TUI lets the run finish without
// pausing, so the code is the run's whatever was stepped through.
func Run(o Options) int {
	stdout, stderr := o.Stdout, o.Stderr
	if stdout == nil {
		stdout = os.Stdout
	}
	if stderr == nil {
		stderr = os.Stderr
	}
	opts := o.Godog
	opts.Concurrency = 1
	var report bytes.Buffer
	opts.Output = colors.Colored(&report)

	scenarios, err := listScenarios(opts)
	if err != nil {
		fmt.Fprintln(stderr, "dnsid-conformance:", err)
		return exitUsage
	}

	recorder := &Recorder{Next: o.Target.Transport()}
	o.Target.HTTPClient = &http.Client{Timeout: 10 * time.Second, Transport: recorder}
	source := &HTTPSource{Target: &conformance.Target{BaseURL: o.Target.BaseURL, Token: o.Target.Token, Resolver: o.Target.Resolver}}
	stepper := &Stepper{State: source, Agent: recorder.Agent}
	m := newModel(stepper, source, o.Target.BaseURL, o.Target.Resolver, scenarios)

	var programOpts []tea.ProgramOption
	programOpts = append(programOpts, tea.WithAltScreen())
	if o.Input != nil {
		programOpts = append(programOpts, tea.WithInput(o.Input))
	}
	if o.Output != nil {
		programOpts = append(programOpts, tea.WithOutput(o.Output))
	}
	p := tea.NewProgram(m, programOpts...)
	recorder.Observe = func(ex Exchange) { p.Send(ex) }
	stepper.Report = func(ev Event) { p.Send(ev) }

	suite := godog.TestSuite{
		Name: "dnsid-conformance",
		ScenarioInitializer: func(sc *godog.ScenarioContext) {
			stepper.Attach(sc)
			o.Steps(sc)
		},
		Options: &opts,
	}
	done := make(chan int, 1)
	go func() {
		status := suite.Run()
		p.Send(runFinished{status: status})
		done <- status
	}()
	if _, err := p.Run(); err != nil {
		fmt.Fprintln(stderr, "dnsid-conformance: tui:", err)
	}
	stepper.Run()
	status := <-done
	_, _ = io.Copy(stdout, &report)
	return status
}

// listScenarios parses the features the options select, as the run will
// again, and lists their scenarios in run order; godog numbers the
// pickles the same way each time it parses the same files, so the run's
// hooks find them by ID.
func listScenarios(opts godog.Options) ([]*scenarioRow, error) {
	features, err := godog.TestSuite{Options: &opts}.RetrieveFeatures()
	if err != nil {
		return nil, err
	}
	var rows []*scenarioRow
	for _, feat := range features {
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
		for _, p := range feat.Pickles {
			rows = append(rows, newScenarioRow(p, feat.Feature.Name, exampleCase(p.AstNodeIds)))
		}
	}
	return rows, nil
}
