package conformance

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
)

// Report is the outcome of one run.
type Report struct {
	GeneratedAt time.Time     `json:"generated_at"`
	Target      string        `json:"target"`
	Suites      []SuiteResult `json:"suites"`
}

// SuiteResult holds the results of one suite in run order.
type SuiteResult struct {
	Name      Suite    `json:"name"`
	Scenarios []Result `json:"scenarios"`
}

// Result is the outcome of one scenario.
type Result struct {
	ID      string   `json:"id"`
	Status  Status   `json:"status"`
	SpecRef string   `json:"spec_ref,omitempty"`
	Tags    []string `json:"tags,omitempty"`
	// PreconditionCode is the stable code of the precondition that stopped
	// the scenario, empty otherwise.
	PreconditionCode string       `json:"precondition_code,omitempty"`
	Steps            []StepResult `json:"steps"`
}

// StepResult is the outcome of one step. Steps after the first that did not
// pass are not listed: they did not run.
type StepResult struct {
	Name   string `json:"name"`
	Status Status `json:"status"`
	Detail string `json:"detail,omitempty"`

	preconditionCode string
}

// Required reports whether the scenario is in the release set.
func (r Result) Required() bool {
	for _, t := range r.Tags {
		if t == TagRequired {
			return true
		}
	}
	return false
}

// failedStep returns the first step that did not pass, if any.
func (r Result) failedStep() (StepResult, bool) {
	for _, s := range r.Steps {
		if s.Status != Pass {
			return s, true
		}
	}
	return StepResult{}, false
}

// Failed reports whether any scenario reported FAIL.
func (r *Report) Failed() bool {
	return r.count(Fail) > 0
}

// Unreachable reports whether any scenario stopped because it could not
// reach the target.
func (r *Report) Unreachable() bool {
	for _, s := range r.Suites {
		for _, sc := range s.Scenarios {
			if sc.Status == Precondition && sc.PreconditionCode == CodeTargetUnreachable {
				return true
			}
		}
	}
	return false
}

// RequiredNotPassed lists the release-set scenarios that did not PASS,
// whether they failed, reported PRECONDITION or were skipped.
func (r *Report) RequiredNotPassed() []Result {
	var out []Result
	for _, s := range r.Suites {
		for _, sc := range s.Scenarios {
			if sc.Required() && sc.Status != Pass {
				out = append(out, sc)
			}
		}
	}
	return out
}

func (r *Report) count(status Status) int {
	n := 0
	for _, s := range r.Suites {
		for _, sc := range s.Scenarios {
			if sc.Status == status {
				n++
			}
		}
	}
	return n
}

// WriteJSON writes the report as indented JSON.
func (r *Report) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// WriteMarkdown writes the report as Markdown: the required scenarios that
// did not pass first, then one table per suite with a scenario per row and
// the step that stopped it.
func (r *Report) WriteMarkdown(w io.Writer) error {
	var b strings.Builder
	fmt.Fprintf(&b, "# DNSid conformance report\n\n")
	fmt.Fprintf(&b, "- Target: `%s`\n", orDash(r.Target))
	fmt.Fprintf(&b, "- Generated: %s\n", r.GeneratedAt.Format(time.RFC3339))
	fmt.Fprintf(&b, "- Scenarios: %d PASS, %d FAIL, %d PRECONDITION, %d SKIPPED\n\n",
		r.count(Pass), r.count(Fail), r.count(Precondition), r.count(Skipped))

	if missing := r.RequiredNotPassed(); len(missing) > 0 {
		fmt.Fprintf(&b, "## Required scenarios that did not pass\n\n")
		fmt.Fprintf(&b, "| Scenario | Status | Step | Detail |\n|---|---|---|---|\n")
		for _, sc := range missing {
			writeRow(&b, sc)
		}
		fmt.Fprintf(&b, "\n")
	}

	for _, s := range r.Suites {
		fmt.Fprintf(&b, "## Suite `%s`\n\n", s.Name)
		if len(s.Scenarios) == 0 {
			fmt.Fprintf(&b, "No scenarios.\n\n")
			continue
		}
		fmt.Fprintf(&b, "| Scenario | Status | Step | Detail |\n|---|---|---|---|\n")
		for _, sc := range s.Scenarios {
			writeRow(&b, sc)
		}
		fmt.Fprintf(&b, "\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func writeRow(b *strings.Builder, sc Result) {
	step, detail := "", ""
	if fs, ok := sc.failedStep(); ok {
		step, detail = fs.Name, fs.Detail
	}
	fmt.Fprintf(b, "| `%s` | %s | %s | %s |\n", sc.ID, sc.Status, orDash(step), cell(detail))
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// cell makes a detail safe for one Markdown table cell: first line only,
// pipes escaped.
func cell(s string) string {
	if s == "" {
		return "-"
	}
	s, _, _ = strings.Cut(s, "\n")
	return strings.ReplaceAll(s, "|", "\\|")
}
