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
	"context"
	"sync"

	"github.com/cucumber/godog"
)

// Event is what the Stepper reports about the run: a ScenarioStarted,
// StepStarted, Paused, StepFinished or ScenarioFinished.
type Event interface {
	event()
}

// ScenarioStarted is reported before a scenario's first step.
type ScenarioStarted struct {
	Scenario *godog.Scenario
}

// StepStarted is reported before a step runs, before any pause.
type StepStarted struct {
	Scenario *godog.Scenario
	Step     *godog.Step
}

// Paused is reported when the runner is blocked before the step until
// the Stepper is advanced. The run reports no Paused for a step it will
// not pause before.
type Paused struct {
	Scenario *godog.Scenario
	Step     *godog.Step
}

// StepFinished is reported after a step with godog's outcome for it and,
// when the Stepper has a State, the registry's state once the step ran.
type StepFinished struct {
	Scenario *godog.Scenario
	Step     *godog.Step
	Status   godog.StepResultStatus
	Err      error
	Snapshot *Snapshot
}

// ScenarioFinished is reported after a scenario's last step, or after the
// step that failed it.
type ScenarioFinished struct {
	Scenario *godog.Scenario
	Err      error
}

func (ScenarioStarted) event()  {}
func (StepStarted) event()      {}
func (Paused) event()           {}
func (StepFinished) event()     {}
func (ScenarioFinished) event() {}

// Stepper attaches to godog's scenario and step hooks from the
// ScenarioInitializer, beside Steps. It reports each event and blocks
// before each step until Next, NextScenario or Run releases it, except
// before the steps a failure skips. After each step it reads the
// registry's state from State, so every StepFinished carries the state
// the step left, whether or not the run paused before it.
type Stepper struct {
	// Report receives every event, on godog's goroutine. Nil drops them.
	Report func(Event)
	// State is read after each step, on godog's goroutine before the next
	// step starts. Nil reads nothing.
	State StateSource
	// Agent names the agent State is read for. Nil means none.
	Agent func() string

	mu       sync.Mutex
	current  *godog.Scenario
	free     bool          // never pause again
	skipping bool          // pause again at the next scenario's first step
	failed   bool          // the current scenario failed; its remaining steps are skipped
	release  chan struct{} // closed to release the step waiting on it
}

// Attach registers the hooks on the scenario. godog calls the initializer
// once per scenario, so Attach is called as often.
func (s *Stepper) Attach(sc *godog.ScenarioContext) {
	sc.Before(s.beforeScenario)
	sc.After(s.afterScenario)
	sc.StepContext().Before(s.beforeStep)
	sc.StepContext().After(s.afterStep)
}

// Next releases the step the runner is paused before.
func (s *Stepper) Next() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.advance()
}

// NextScenario releases the paused step and runs on to the first step of
// the next scenario.
func (s *Stepper) NextScenario() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.skipping = true
	s.advance()
}

// Run releases the paused step and never pauses again, so the run ends
// with godog's exit code.
func (s *Stepper) Run() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.free = true
	s.advance()
}

func (s *Stepper) advance() {
	if s.release != nil {
		close(s.release)
		s.release = nil
	}
}

func (s *Stepper) report(ev Event) {
	if s.Report != nil {
		s.Report(ev)
	}
}

func (s *Stepper) beforeScenario(ctx context.Context, sc *godog.Scenario) (context.Context, error) {
	s.mu.Lock()
	s.current, s.skipping, s.failed = sc, false, false
	s.mu.Unlock()
	s.report(ScenarioStarted{Scenario: sc})
	return ctx, nil
}

func (s *Stepper) beforeStep(ctx context.Context, st *godog.Step) (context.Context, error) {
	s.mu.Lock()
	sc := s.current
	pause := !s.free && !s.skipping && !s.failed
	var release chan struct{}
	if pause {
		release = make(chan struct{})
		s.release = release
	}
	s.mu.Unlock()
	s.report(StepStarted{Scenario: sc, Step: st})
	if pause {
		s.report(Paused{Scenario: sc, Step: st})
		<-release
	}
	return WithStep(ctx, st.Id), nil
}

func (s *Stepper) afterStep(ctx context.Context, st *godog.Step, status godog.StepResultStatus, err error) (context.Context, error) {
	s.mu.Lock()
	sc := s.current
	if status != godog.StepPassed && status != godog.StepSkipped {
		s.failed = true
	}
	s.mu.Unlock()
	fin := StepFinished{Scenario: sc, Step: st, Status: status, Err: err}
	if s.State != nil {
		agent := ""
		if s.Agent != nil {
			agent = s.Agent()
		}
		snap := s.State.Snapshot(ctx, agent)
		fin.Snapshot = &snap
	}
	s.report(fin)
	return ctx, nil
}

func (s *Stepper) afterScenario(ctx context.Context, sc *godog.Scenario, err error) (context.Context, error) {
	s.report(ScenarioFinished{Scenario: sc, Err: err})
	return ctx, nil
}
