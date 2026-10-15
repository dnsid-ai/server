// Package conformance is the harness of a black-box runner that exercises
// a registry over HTTP and reports whether it behaves as a DNSid registry.
// It is the acceptance gate for this server and the compatibility test for
// any other implementation, so it imports only the standard library: the
// scenarios in the scenarios package may add dnsid-go, and nothing under
// conformance ever imports server code.
//
// A Scenario is an ordered list of named Steps that share state through
// closures, with an optional Cleanup hook. Every scenario belongs to exactly
// one Suite. Run executes the chosen suites of a catalogue against a Target
// and produces a Report; List describes the catalogue without running it.
package conformance

import (
	"context"
	"errors"
	"fmt"
	"slices"
)

// Status is the outcome of a scenario or of one of its steps.
type Status string

const (
	// Pass means every step succeeded.
	Pass Status = "PASS"
	// Fail means a step's assertion failed: the target is wrong.
	Fail Status = "FAIL"
	// Precondition means the target does not offer what the scenario needs,
	// or the runner could not reach it. The scenario is reported, not
	// counted as a failure.
	Precondition Status = "PRECONDITION"
	// Skipped marks a scenario left out with --skip. It appears in the
	// report so a reviewer sees which required scenarios did not run.
	Skipped Status = "SKIPPED"
)

// Suite is a named group of scenarios a registry implementation adopts as a
// unit: spec for what the draft requires, the others for compatibility with
// this server's reference contract.
type Suite string

// The suites, in the order a target adopts them. docs/conformance.md says
// what each covers and what it needs.
const (
	SuiteSpec        Suite = "spec"
	SuiteCore        Suite = "core"
	SuiteAuth        Suite = "auth"
	SuiteLifecycle   Suite = "lifecycle"
	SuiteOIDC        Suite = "oidc"
	SuiteTLogWrite   Suite = "tlog-write"
	SuiteSelfManaged Suite = "self-managed"
)

// Suites lists every suite in the order a target adopts them.
var Suites = []Suite{
	SuiteSpec,
	SuiteCore,
	SuiteAuth,
	SuiteLifecycle,
	SuiteOIDC,
	SuiteTLogWrite,
	SuiteSelfManaged,
}

// ParseSuite returns the Suite named by s or an error naming the valid
// suites.
func ParseSuite(s string) (Suite, error) {
	if !slices.Contains(Suites, Suite(s)) {
		return "", fmt.Errorf("unknown suite %q (want one of %v)", s, Suites)
	}
	return Suite(s), nil
}

// TagRequired marks a scenario as part of the release set: behaviour a
// release of this server must show on every store profile. With --release
// any required scenario that did not PASS fails the run.
const TagRequired = "required"

// Scenario is one ordered sequence of conformance steps against a registry.
// Build a fresh Scenario per run: steps share state through the closures
// the constructor creates.
type Scenario struct {
	// ID is stable. It is used by --skip and in reports.
	ID string
	// Suite is the one suite the scenario belongs to.
	Suite Suite
	// SpecRef is the draft section for a spec scenario, empty otherwise.
	SpecRef string
	// Tags are free-form, such as required, security or edge-case.
	Tags []string
	// Steps run in order. The first step that returns an error ends the
	// scenario.
	Steps []Step
	// Cleanup runs after the steps whether or not they passed. Its error
	// is reported as a step named "cleanup" and counts against the
	// scenario the way a step's error does.
	Cleanup func(ctx context.Context, t *Target) error
}

// Step is one named action in a scenario.
type Step struct {
	// Name is stable so a behaviour-driven front end can map onto it.
	Name string
	// Run returns nil on success, a PreconditionError when the target does
	// not offer what the step needs, and any other error on an assertion
	// failure.
	Run func(ctx context.Context, t *Target) error
}

// PreconditionError reports that the target does not offer what a scenario
// needs, or could not be reached, so the scenario cannot say whether the
// target is right or wrong. Code is stable, such as self_managed_disabled
// or target_unreachable.
type PreconditionError struct {
	Code   string
	Detail string
}

func (e *PreconditionError) Error() string {
	if e.Detail == "" {
		return e.Code
	}
	return e.Code + ": " + e.Detail
}

// Preconditionf returns a PreconditionError with a formatted detail.
func Preconditionf(code, format string, args ...any) error {
	return &PreconditionError{Code: code, Detail: fmt.Sprintf(format, args...)}
}

// CodeTargetUnreachable is the precondition code for a target the runner
// could not connect to. The command exits 2 when a scenario reports it.
const CodeTargetUnreachable = "target_unreachable"

// CodeMissingBaseURL is the precondition code for a scenario that needs
// --base-url when none was given.
const CodeMissingBaseURL = "missing_base_url"

// CodeMissingAPIKey is the precondition code for a scenario that needs an
// admin key, which the auth suite does, when --api-key was not given.
const CodeMissingAPIKey = "missing_api_key"

// classify maps a step's error to its status and, for a precondition, its
// code.
func classify(err error) (Status, string) {
	if err == nil {
		return Pass, ""
	}
	var pe *PreconditionError
	if errors.As(err, &pe) {
		return Precondition, pe.Code
	}
	return Fail, ""
}
