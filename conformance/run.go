package conformance

import (
	"context"
	"fmt"
	"runtime/debug"
	"slices"
	"time"
)

// Options configure one run.
type Options struct {
	Target Target
	// Suites to run, in this order. Empty runs every suite in table order.
	// A suite named twice runs once.
	Suites []Suite
	// Skip lists scenario IDs to leave out. They appear in the report as
	// SKIPPED. An ID that is in no scenario is an error.
	Skip []string
	// Scenarios is the catalogue to draw from, such as scenarios.All().
	// With none, nothing runs and every chosen suite is reported empty.
	Scenarios []*Scenario
	// Now stamps the report. Nil means time.Now.
	Now func() time.Time
}

// Run executes every scenario of the chosen suites against the target and
// returns the report. It returns an error when the options are unusable
// or the context ends before the run does; a target that misbehaves or
// cannot be reached shows up in the report, not here.
func Run(ctx context.Context, opts Options) (*Report, error) {
	suites, err := normalizeSuites(opts.Suites)
	if err != nil {
		return nil, err
	}
	for _, id := range opts.Skip {
		if !slices.ContainsFunc(opts.Scenarios, func(sc *Scenario) bool { return sc.ID == id }) {
			return nil, fmt.Errorf("unknown scenario %q in skip", id)
		}
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}

	report := &Report{
		GeneratedAt: now().UTC(),
		Target:      opts.Target.BaseURL,
	}
	for _, suite := range suites {
		sr := SuiteResult{Name: suite, Scenarios: []Result{}}
		for _, sc := range opts.Scenarios {
			if sc.Suite != suite {
				continue
			}
			if err := ctx.Err(); err != nil {
				report.Suites = append(report.Suites, sr)
				return report, err
			}
			if slices.Contains(opts.Skip, sc.ID) {
				sr.Scenarios = append(sr.Scenarios, Result{ID: sc.ID, Status: Skipped, Tags: sc.Tags, SpecRef: sc.SpecRef, Steps: []StepResult{}})
				continue
			}
			sr.Scenarios = append(sr.Scenarios, runScenario(ctx, &opts.Target, sc))
		}
		report.Suites = append(report.Suites, sr)
	}
	return report, nil
}

// normalizeSuites validates the suites and drops repeats, keeping the first
// occurrence's position. Empty means every suite in table order.
func normalizeSuites(suites []Suite) ([]Suite, error) {
	if len(suites) == 0 {
		return Suites, nil
	}
	out := make([]Suite, 0, len(suites))
	for _, s := range suites {
		if _, err := ParseSuite(string(s)); err != nil {
			return nil, err
		}
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out, nil
}

// runScenario runs the steps in order, stops at the first that does not
// pass, then runs Cleanup. A panic in a step is a FAIL with the stack as
// detail, so one broken scenario cannot take down the run.
func runScenario(ctx context.Context, t *Target, sc *Scenario) Result {
	res := Result{ID: sc.ID, Status: Pass, Tags: sc.Tags, SpecRef: sc.SpecRef, Steps: []StepResult{}}
	for _, step := range sc.Steps {
		sr, code := runStep(ctx, t, step.Name, step.Run)
		res.Steps = append(res.Steps, sr)
		if sr.Status != Pass {
			res.Status, res.PreconditionCode = sr.Status, code
			break
		}
	}
	if sc.Cleanup != nil {
		sr, code := runStep(ctx, t, "cleanup", sc.Cleanup)
		res.Steps = append(res.Steps, sr)
		// A failed cleanup fails the scenario outright; a precondition in
		// cleanup is the scenario's outcome only when the steps passed.
		if sr.Status == Fail || res.Status == Pass {
			res.Status, res.PreconditionCode = sr.Status, code
		}
	}
	return res
}

// runStep runs one step and returns its result and, for a precondition,
// the code.
func runStep(ctx context.Context, t *Target, name string, run func(context.Context, *Target) error) (sr StepResult, code string) {
	sr = StepResult{Name: name, Status: Pass}
	defer func() {
		if r := recover(); r != nil {
			sr.Status, code = Fail, ""
			sr.Detail = fmt.Sprintf("panic: %v\n%s", r, debug.Stack())
		}
	}()
	err := run(ctx, t)
	sr.Status, code = classify(err)
	if err != nil {
		sr.Detail = err.Error()
	}
	return sr, code
}
