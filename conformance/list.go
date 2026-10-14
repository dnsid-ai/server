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
// running anything. Empty suites means every suite; a suite named twice
// is listed once.
func List(suites []Suite, catalog []*Scenario) ([]ScenarioInfo, error) {
	suites, err := normalizeSuites(suites)
	if err != nil {
		return nil, err
	}
	var out []ScenarioInfo
	for _, suite := range suites {
		for _, sc := range catalog {
			if sc.Suite != suite {
				continue
			}
			info := ScenarioInfo{ID: sc.ID, Suite: sc.Suite, SpecRef: sc.SpecRef, Tags: sc.Tags, Steps: make([]string, 0, len(sc.Steps))}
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
		return writeListJSON(w, list)
	case FormatMarkdown:
		return writeListMarkdown(w, list)
	case FormatPretty:
		return writeListPretty(w, list, color)
	}
	_, err := ParseFormat(string(f))
	return err
}

func writeListJSON(w io.Writer, list []ScenarioInfo) error {
	if list == nil {
		list = []ScenarioInfo{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(list)
}

func writeListMarkdown(w io.Writer, list []ScenarioInfo) error {
	var b strings.Builder
	b.WriteString("| Suite | Scenario | Spec | Tags | Steps |\n|---|---|---|---|---|\n")
	for _, sc := range list {
		fmt.Fprintf(&b, "| %s | `%s` | %s | %s | %s |\n",
			sc.Suite, sc.ID, orDash(sc.SpecRef), orDash(strings.Join(sc.Tags, ", ")), strings.Join(sc.Steps, ", "))
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func writeListPretty(w io.Writer, list []ScenarioInfo, color bool) error {
	paint := painter(color)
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
