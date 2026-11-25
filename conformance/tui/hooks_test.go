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
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/cucumber/godog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/conformance"
)

// healthy is a target that answers the health and version routes and
// refuses everything else, so a registration fails and the steps after
// it are skipped.
func healthy(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("GET /version", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version":"test"}`))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"not_found","message":"stub"}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// startRun runs the core scenarios the tags select on another goroutine
// with the Stepper attached, as Run does, and returns the events as they
// are reported and the exit code once the run ends.
func startRun(t *testing.T, target *conformance.Target, tags string, state StateSource) (*Stepper, <-chan Event, <-chan int) {
	t.Helper()
	events := make(chan Event, 64)
	s := &Stepper{Report: func(ev Event) { events <- ev }, State: state}
	if target.HTTPClient != nil {
		if rec, ok := target.HTTPClient.Transport.(*Recorder); ok {
			s.Agent = rec.Agent
		}
	}
	done := make(chan int, 1)
	go func() {
		done <- godog.TestSuite{
			Name: "test",
			ScenarioInitializer: func(sc *godog.ScenarioContext) {
				s.Attach(sc)
				conformance.Steps(sc)
			},
			Options: &godog.Options{
				Format:         "progress",
				Output:         io.Discard,
				NoColors:       true,
				Strict:         true,
				FS:             conformance.Features,
				Paths:          []string{conformance.SuiteCore.Path()},
				Tags:           tags,
				DefaultContext: conformance.WithTarget(context.Background(), target),
			},
		}.Run()
	}()
	return s, events, done
}

// next returns the next event, failing the test when none comes in time.
func next(t *testing.T, events <-chan Event) Event {
	t.Helper()
	select {
	case ev := <-events:
		return ev
	case <-time.After(5 * time.Second):
		t.Fatal("no event within 5s")
		return nil
	}
}

// none checks that no event comes for a while: the runner is blocked.
func none(t *testing.T, events <-chan Event) {
	t.Helper()
	select {
	case ev := <-events:
		t.Fatalf("got %T while the runner should be paused", ev)
	case <-time.After(100 * time.Millisecond):
	}
}

func finished(t *testing.T, done <-chan int) int {
	t.Helper()
	select {
	case status := <-done:
		return status
	case <-time.After(5 * time.Second):
		t.Fatal("the run did not finish within 5s")
		return -1
	}
}

func TestStepperPausesBeforeEachStep(t *testing.T) {
	var exchanges []Exchange
	rec := &Recorder{Observe: func(ex Exchange) { exchanges = append(exchanges, ex) }}
	target := &conformance.Target{BaseURL: healthy(t).URL, HTTPClient: &http.Client{Transport: rec}}
	s, events, done := startRun(t, target, "@health", nil)

	started, ok := next(t, events).(ScenarioStarted)
	require.True(t, ok)
	assert.Equal(t, "@health", started.Scenario.Tags[0].Name)
	first, ok := next(t, events).(StepStarted)
	require.True(t, ok)
	assert.Equal(t, "the runner reads /health", first.Step.Text)
	paused, ok := next(t, events).(Paused)
	require.True(t, ok)
	assert.Equal(t, first.Step.Id, paused.Step.Id)
	none(t, events)
	assert.Empty(t, exchanges, "nothing is sent before the step is released")

	s.Next()
	fin, ok := next(t, events).(StepFinished)
	require.True(t, ok)
	assert.Equal(t, godog.StepPassed, fin.Status)
	assert.NoError(t, fin.Err)
	require.Len(t, exchanges, 1)
	assert.Equal(t, first.Step.Id, exchanges[0].StepID, "the exchange is attributed to the step through the context")

	second, ok := next(t, events).(StepStarted)
	require.True(t, ok)
	assert.Equal(t, "the registry answers 200 with:", second.Step.Text)
	_, ok = next(t, events).(Paused)
	require.True(t, ok)
	none(t, events)

	s.Next()
	_, ok = next(t, events).(StepFinished)
	require.True(t, ok)
	_, ok = next(t, events).(ScenarioFinished)
	require.True(t, ok)
	assert.Equal(t, 0, finished(t, done))
}

func TestStepperRunsToTheNextScenarioAndToTheEnd(t *testing.T) {
	target := &conformance.Target{BaseURL: healthy(t).URL}
	s, events, done := startRun(t, target, "@health,@version", nil)

	_ = next(t, events).(ScenarioStarted)
	_ = next(t, events).(StepStarted)
	_ = next(t, events).(Paused)
	s.NextScenario()
	// The rest of the health scenario runs without a pause.
	_ = next(t, events).(StepFinished)
	_ = next(t, events).(StepStarted)
	_ = next(t, events).(StepFinished)
	_ = next(t, events).(ScenarioFinished)
	started := next(t, events).(ScenarioStarted)
	assert.Equal(t, "@version", started.Scenario.Tags[0].Name)
	_ = next(t, events).(StepStarted)
	_ = next(t, events).(Paused)
	none(t, events)

	s.Run()
	var kinds []string
	for ev := next(t, events); ; ev = next(t, events) {
		switch ev.(type) {
		case Paused:
			t.Fatal("paused after Run")
		case ScenarioFinished:
			kinds = append(kinds, "scenario")
		default:
			kinds = append(kinds, "step")
		}
		if _, ok := ev.(ScenarioFinished); ok {
			break
		}
	}
	assert.Equal(t, []string{"step", "step", "step", "scenario"}, kinds)
	assert.Equal(t, 0, finished(t, done))
}

func TestStepperDoesNotPauseBeforeSkippedSteps(t *testing.T) {
	target := &conformance.Target{BaseURL: healthy(t).URL}
	s, events, done := startRun(t, target, "@jwks", nil)

	_ = next(t, events).(ScenarioStarted)
	// The Background's step, then the registration the stub refuses.
	for range 2 {
		_ = next(t, events).(StepStarted)
		_ = next(t, events).(Paused)
		s.Next()
		_ = next(t, events).(StepFinished)
	}
	// godog closes the scenario at the failing step, then runs the hooks
	// of the two steps it skips, which are not paused before.
	fin := next(t, events).(ScenarioFinished)
	assert.Error(t, fin.Err)
	for range 2 {
		_ = next(t, events).(StepStarted)
		skipped := next(t, events).(StepFinished)
		assert.Equal(t, godog.StepSkipped, skipped.Status)
	}
	assert.Equal(t, 1, finished(t, done))
}

// countingSource is a StateSource that counts its reads and reports the
// agent it was asked for.
type countingSource struct {
	mu     sync.Mutex
	agents []string
}

func (c *countingSource) Snapshot(_ context.Context, agent string) Snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.agents = append(c.agents, agent)
	return Snapshot{Taken: time.Now(), Agent: agent, Status: fmt.Sprintf("S%d", len(c.agents))}
}

func TestStepperReadsTheStateAfterEachStepWhetherOrNotItPaused(t *testing.T) {
	rec := &Recorder{}
	target := &conformance.Target{BaseURL: healthy(t).URL, HTTPClient: &http.Client{Transport: rec}}
	state := &countingSource{}
	s, events, done := startRun(t, target, "@health,@version", state)

	_ = next(t, events).(ScenarioStarted)
	_ = next(t, events).(StepStarted)
	_ = next(t, events).(Paused)
	assert.Empty(t, state.agents, "nothing is read before the first step runs")
	s.Run()

	var snaps []string
	for ev := next(t, events); ; ev = next(t, events) {
		if fin, ok := ev.(StepFinished); ok {
			require.NotNil(t, fin.Snapshot, "every finished step carries the state it left")
			assert.Empty(t, fin.Snapshot.Agent, "no registration in these scenarios")
			snaps = append(snaps, fin.Snapshot.Status)
		}
		if sc, ok := ev.(ScenarioFinished); ok && sc.Scenario.Tags[0].Name == "@version" {
			break
		}
	}
	assert.Equal(t, []string{"S1", "S2", "S3", "S4"}, snaps, "one read per step, in order, so each is the state before the next step")
	assert.Equal(t, 0, finished(t, done))
}
