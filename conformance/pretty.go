package conformance

import (
	"fmt"
	"io"
	"strings"
)

// Format names one rendering of a Report.
type Format string

const (
	// FormatPretty is a human-readable text report, coloured when the
	// caller says the output is a terminal.
	FormatPretty Format = "pretty"
	// FormatJSON is the machine-readable report.
	FormatJSON Format = "json"
	// FormatMarkdown is the report as Markdown tables, for a job summary or
	// a pull request.
	FormatMarkdown Format = "markdown"
)

// Formats lists every format.
var Formats = []Format{FormatPretty, FormatJSON, FormatMarkdown}

// ParseFormat returns the Format named by s or an error naming the valid
// formats.
func ParseFormat(s string) (Format, error) {
	for _, f := range Formats {
		if string(f) == s {
			return f, nil
		}
	}
	return "", fmt.Errorf("unknown format %q (want one of %v)", s, Formats)
}

// Write renders the report in the given format. color applies to
// FormatPretty only.
func (r *Report) Write(w io.Writer, f Format, color bool) error {
	switch f {
	case FormatJSON:
		return r.WriteJSON(w)
	case FormatMarkdown:
		return r.WriteMarkdown(w)
	case FormatPretty:
		return r.WritePretty(w, color)
	}
	_, err := ParseFormat(string(f))
	return err
}

// ANSI SGR sequences for the pretty report.
const (
	ansiReset  = "\x1b[0m"
	ansiBold   = "\x1b[1m"
	ansiDim    = "\x1b[2m"
	ansiRed    = "\x1b[31m"
	ansiGreen  = "\x1b[32m"
	ansiYellow = "\x1b[33m"
)

// WritePretty writes the report for a person at a terminal: one line per
// scenario under its suite, the required scenarios that did not pass, and
// a one-line tally. With color, statuses are coloured with ANSI escapes.
func (r *Report) WritePretty(w io.Writer, color bool) error {
	paint := func(code, s string) string {
		if !color {
			return s
		}
		return code + s + ansiReset
	}
	status := func(s Status) string {
		switch s {
		case Pass:
			return paint(ansiGreen, string(s))
		case Fail:
			return paint(ansiRed, string(s))
		case Precondition:
			return paint(ansiYellow, string(s))
		default:
			return paint(ansiDim, string(s))
		}
	}
	width := 0
	for _, s := range r.Suites {
		for _, sc := range s.Scenarios {
			width = max(width, len(sc.ID))
		}
	}
	line := func(b *strings.Builder, sc Result) {
		fmt.Fprintf(b, "  %-*s  %s", width, sc.ID, status(sc.Status))
		if fs, ok := sc.failedStep(); ok {
			fmt.Fprintf(b, "  %s: %s", fs.Name, cell(fs.Detail))
		}
		b.WriteString("\n")
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%s target %s\n", paint(ansiBold, "dnsid-conformance"), orDash(r.Target))
	for _, s := range r.Suites {
		fmt.Fprintf(&b, "\n%s\n", paint(ansiBold, string(s.Name)))
		if len(s.Scenarios) == 0 {
			fmt.Fprintf(&b, "  %s\n", paint(ansiDim, "no scenarios"))
			continue
		}
		for _, sc := range s.Scenarios {
			line(&b, sc)
		}
	}
	if missing := r.RequiredNotPassed(); len(missing) > 0 {
		fmt.Fprintf(&b, "\n%s\n", paint(ansiBold, "required scenarios that did not pass"))
		for _, sc := range missing {
			line(&b, sc)
		}
	}
	fmt.Fprintf(&b, "\n%d passed, %d failed, %d precondition, %d skipped\n",
		r.count(Pass), r.count(Fail), r.count(Precondition), r.count(Skipped))
	_, err := io.WriteString(w, b.String())
	return err
}
