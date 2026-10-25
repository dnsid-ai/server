// Command dnsid-conformance is the black-box acceptance runner for a DNSid
// registry. It reaches the target over HTTP the way a client does and runs
// the conformance feature files under godog, whose flags and formats it
// exposes as its own.
//
// Exit codes are godog's: 0 when every scenario passed, 1 when one failed,
// 2 when the flags or the suites could not be used.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"slices"
	"strings"

	"github.com/cucumber/godog"
	"github.com/cucumber/godog/colors"

	"github.com/dnsid-ai/server/buildinfo"
	"github.com/dnsid-ai/server/conformance"
	"github.com/dnsid-ai/server/conformance/tui"
)

const exitUsage = 2

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run executes the command and returns its exit code, so main and tests
// share one path. Flags are godog's, plus --base-url, --apex-zone, --tui
// and --version.
func run(args []string, stdout, stderr io.Writer) int {
	opts := godog.Options{Format: conformance.FormatPretty, Output: colors.Colored(stdout), FS: conformance.Features, Strict: true}
	set := flag.NewFlagSet("dnsid-conformance", flag.ContinueOnError)
	set.SetOutput(stderr)
	set.Usage = func() {
		fmt.Fprintf(stderr, "usage: dnsid-conformance --base-url URL [flags] [suite ...]\n\nSuites, in the order a target adopts them: %s. None means every suite that has scenarios.\n\n", join(conformance.Suites))
		set.PrintDefaults()
	}
	godog.BindFlags("", set, &opts)
	baseURL := set.String("base-url", "", "origin of the reference API, such as http://localhost:8080")
	apexZone := set.String("apex-zone", "", "a zone the registry holds whose own name the apex scenarios register; absent, they are skipped")
	version := set.Bool("version", false, "print the version and exit")
	stepThrough := set.Bool("tui", false, "step through the run at the terminal, showing each request and the server's state")
	if err := set.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return exitUsage
	}
	if *version {
		fmt.Fprintf(stdout, "dnsid-conformance %s (%s)\n", buildinfo.Version, buildinfo.Commit)
		return 0
	}
	paths, err := suitePaths(set.Args())
	if err != nil {
		fmt.Fprintln(stderr, "dnsid-conformance:", err)
		return exitUsage
	}
	if !opts.ShowStepDefinitions {
		if err := checkBaseURL(*baseURL); err != nil {
			fmt.Fprintln(stderr, "dnsid-conformance:", err)
			return exitUsage
		}
	}
	opts.Paths = paths
	target := &conformance.Target{BaseURL: *baseURL, ApexZone: *apexZone}
	opts.DefaultContext = conformance.WithTarget(context.Background(), target)
	if *stepThrough && !opts.ShowStepDefinitions {
		return tui.Run(tui.Options{Godog: opts, Target: target, Steps: conformance.Steps, Stdout: stdout, Stderr: stderr})
	}
	status := godog.TestSuite{Name: "dnsid-conformance", ScenarioInitializer: conformance.Steps, Options: &opts}.Run()
	if opts.ShowStepDefinitions {
		// godog prints the definitions and then returns its option-error
		// code. Printing them is the request, so the exit is clean.
		return 0
	}
	return status
}

// suitePaths turns the suites named on the command line into the feature
// directories godog runs, in the order given. No names means every suite
// that has scenarios, in table order; a named suite must exist and have
// scenarios.
func suitePaths(names []string) ([]string, error) {
	var paths []string
	if len(names) == 0 {
		for _, s := range conformance.Suites {
			if _, err := fs.Stat(conformance.Features, s.Path()); err == nil {
				paths = append(paths, s.Path())
			}
		}
		return paths, nil
	}
	for _, name := range names {
		s := conformance.Suite(name)
		if !slices.Contains(conformance.Suites, s) {
			return nil, fmt.Errorf("unknown suite %q (want one of %s)", name, join(conformance.Suites))
		}
		if _, err := fs.Stat(conformance.Features, s.Path()); err != nil {
			return nil, fmt.Errorf("suite %q has no scenarios yet", name)
		}
		paths = append(paths, s.Path())
	}
	return paths, nil
}

// checkBaseURL rejects a base URL the client cannot use, so a typo is a
// usage error and not a run that fails every scenario.
func checkBaseURL(raw string) error {
	if raw == "" {
		return errors.New("--base-url is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("--base-url: %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("--base-url %q must be an http or https origin such as http://localhost:8080", raw)
	}
	return nil
}

func join(suites []conformance.Suite) string {
	names := make([]string, len(suites))
	for i, s := range suites {
		names[i] = string(s)
	}
	return strings.Join(names, ", ")
}
