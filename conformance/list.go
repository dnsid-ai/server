package conformance

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// ScenarioInfo is a scenario's metadata without its code, for listing.
type ScenarioInfo struct {
	ID      string   `json:"id"`
	Suite   Suite    `json:"suite"`
	SpecRef string   `json:"spec_ref,omitempty"`
	Tags    []string `json:"tags,omitempty"`
	Steps   []string `json:"steps"`
}

// List describes the scenarios of the given suites in run order, without
// running anything. Empty suites means every suite; a nil catalog means
// Scenarios().
func List(suites []Suite, catalog []*Scenario) ([]ScenarioInfo, error) {
	if len(suites) == 0 {
		suites = Suites
	}
	for _, s := range suites {
		if _, err := ParseSuite(string(s)); err != nil {
			return nil, err
		}
	}
	if catalog == nil {
		catalog = Scenarios()
	}
	var out []ScenarioInfo
	for _, suite := range suites {
		for _, sc := range catalog {
			if sc.Suite != suite {
				continue
			}
			info := ScenarioInfo{ID: sc.ID, Suite: sc.Suite, SpecRef: sc.SpecRef, Tags: sc.Tags}
			for _, st := range sc.Steps {
				info.Steps = append(info.Steps, st.Name)
			}
			out = append(out, info)
		}
	}
	return out, nil
}

// WriteList renders a listing in the given format. color applies to
// FormatPretty only.
func WriteList(w io.Writer, list []ScenarioInfo, f Format, color bool) error {
	switch f {
	case FormatJSON:
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		if list == nil {
			list = []ScenarioInfo{}
		}
		return enc.Encode(list)
	case FormatMarkdown:
		var b strings.Builder
		fmt.Fprintf(&b, "| Suite | Scenario | Spec | Tags | Steps |\n|---|---|---|---|---|\n")
		for _, sc := range list {
			fmt.Fprintf(&b, "| %s | `%s` | %s | %s | %s |\n",
				sc.Suite, sc.ID, orDash(sc.SpecRef), orDash(strings.Join(sc.Tags, ", ")), strings.Join(sc.Steps, ", "))
		}
		_, err := io.WriteString(w, b.String())
		return err
	case FormatPretty:
		paint := func(code, s string) string {
			if !color {
				return s
			}
			return code + s + ansiReset
		}
		var b strings.Builder
		var current Suite
		for _, sc := range list {
			if sc.Suite != current {
				if current != "" {
					b.WriteString("\n")
				}
				current = sc.Suite
				fmt.Fprintf(&b, "%s\n", paint(ansiBold, string(current)))
			}
			fmt.Fprintf(&b, "  %s", sc.ID)
			if sc.SpecRef != "" {
				fmt.Fprintf(&b, "  %s", paint(ansiDim, "§"+sc.SpecRef))
			}
			if len(sc.Tags) > 0 {
				fmt.Fprintf(&b, "  %s", paint(ansiDim, strings.Join(sc.Tags, " ")))
			}
			fmt.Fprintf(&b, "\n    %s\n", strings.Join(sc.Steps, ", "))
		}
		if len(list) == 0 {
			b.WriteString(paint(ansiDim, "no scenarios") + "\n")
		}
		_, err := io.WriteString(w, b.String())
		return err
	}
	_, err := ParseFormat(string(f))
	return err
}
