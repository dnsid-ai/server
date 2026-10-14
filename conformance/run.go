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
	Suites []Suite
	// Skip lists scenario IDs to leave out. They appear in the report as
	// SKIPPED.
	Skip []string
	// Scenarios is the catalogue to draw from, such as scenarios.All().
	// With none, nothing runs and every chosen suite is reported empty.
	Scenarios []*Scenario
	// Now stamps the report. Nil means time.Now.
	Now func() time.Time
}

// Run executes every scenario of the chosen suites against the target and
// returns the report. It returns an error only when the options are
// unusable; a target that misbehaves or cannot be reached shows up in the
// report, not here.
func Run(ctx context.Context, opts Options) (*Report, error) {
	suites := opts.Suites
	if len(suites) == 0 {
		suites = Suites
	}
	for _, s := range suites {
		if _, err := ParseSuite(string(s)); err != nil {
			return nil, err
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
			if slices.Contains(opts.Skip, sc.ID) {
				sr.Scenarios = append(sr.Scenarios, Result{ID: sc.ID, Status: Skipped, Tags: sc.Tags, SpecRef: sc.SpecRef})
				continue
			}
			sr.Scenarios = append(sr.Scenarios, runScenario(ctx, &opts.Target, sc))
		}
		report.Suites = append(report.Suites, sr)
	}
	return report, nil
}

// runScenario runs the steps in order, stops at the first that does not
// pass, then runs Cleanup. A panic in a step is a FAIL with the stack as
// detail, so one broken scenario cannot take down the run.
func runScenario(ctx context.Context, t *Target, sc *Scenario) Result {
	res := Result{ID: sc.ID, Status: Pass, Tags: sc.Tags, SpecRef: sc.SpecRef, Steps: []StepResult{}}
	for _, step := range sc.Steps {
		sr := runStep(ctx, t, step.Name, step.Run)
		res.Steps = append(res.Steps, sr)
		if sr.Status != Pass {
			res.Status = sr.Status
			res.PreconditionCode = sr.preconditionCode
			break
		}
	}
	if sc.Cleanup != nil {
		sr := runStep(ctx, t, "cleanup", sc.Cleanup)
		res.Steps = append(res.Steps, sr)
		if sr.Status == Fail {
			res.Status = Fail
		}
	}
	return res
}

func runStep(ctx context.Context, t *Target, name string, run func(context.Context, *Target) error) (sr StepResult) {
	sr = StepResult{Name: name, Status: Pass}
	defer func() {
		if r := recover(); r != nil {
			sr.Status = Fail
			sr.Detail = fmt.Sprintf("panic: %v\n%s", r, debug.Stack())
		}
	}()
	err := run(ctx, t)
	sr.Status = statusOf(err)
	if err != nil {
		sr.Detail = err.Error()
		sr.preconditionCode = preconditionCode(err)
	}
	return sr
}
