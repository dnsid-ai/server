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
	"strings"

	"github.com/cucumber/godog"
	"github.com/cucumber/godog/colors"

	"github.com/dnsid-ai/server/buildinfo"
	"github.com/dnsid-ai/server/conformance"
)

const exitUsage = 2

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run executes the command and returns its exit code, so main and tests
// share one path. Flags are godog's, plus --base-url and --version.
func run(args []string, stdout, stderr io.Writer) int {
	opts := godog.Options{Format: "pretty", Output: colors.Colored(stdout), FS: conformance.Features, Strict: true}
	set := flag.NewFlagSet("dnsid-conformance", flag.ContinueOnError)
	set.SetOutput(stderr)
	set.Usage = func() {
		fmt.Fprintf(stderr, "usage: dnsid-conformance --base-url URL [flags] [suite ...]\n\nSuites, in the order a target adopts them: %s. None means every suite that has scenarios.\n\n", join(conformance.Suites))
		set.PrintDefaults()
	}
	godog.BindFlags("", set, &opts)
	baseURL := set.String("base-url", "", "origin of the reference API, such as http://localhost:8080")
	version := set.Bool("version", false, "print the version and exit")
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
	opts.Format = formats(opts.Format)
	opts.DefaultContext = conformance.WithTarget(context.Background(), &conformance.Target{BaseURL: *baseURL})
	status := godog.TestSuite{Name: "dnsid-conformance", ScenarioInitializer: conformance.Steps, Options: &opts}.Run()
	if opts.ShowStepDefinitions {
		// godog prints the definitions and then returns its option-error
		// code; printing them is what was asked for.
		return 0
	}
	return status
}

// formats maps the command's format names onto godog's: pretty is this
// repo's one-line-per-scenario report and verbose is godog's own pretty,
// which lists every step. godog finds formatters first-match, so its
// pretty could not simply be replaced. The list form "a,b:file" is kept.
func formats(spec string) string {
	names := map[string]string{"pretty": conformance.FormatScenarios, "verbose": "pretty"}
	parts := strings.Split(spec, ",")
	for i, part := range parts {
		name, file, hasFile := strings.Cut(part, ":")
		if mapped, ok := names[name]; ok {
			name = mapped
		}
		if hasFile {
			name += ":" + file
		}
		parts[i] = name
	}
	return strings.Join(parts, ",")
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
		if !contains(conformance.Suites, s) {
			return nil, fmt.Errorf("unknown suite %q (want one of %s)", name, join(conformance.Suites))
		}
		if _, err := fs.Stat(conformance.Features, s.Path()); err != nil {
			return nil, fmt.Errorf("suite %q has no scenarios yet", name)
		}
		paths = append(paths, s.Path())
	}
	return paths, nil
}

// checkBaseURL rejects a base URL the client could not use, so a typo is
// a usage error rather than a run that fails every scenario.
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

func contains(suites []conformance.Suite, s conformance.Suite) bool {
	for _, x := range suites {
		if x == s {
			return true
		}
	}
	return false
}

func join(suites []conformance.Suite) string {
	names := make([]string, len(suites))
	for i, s := range suites {
		names[i] = string(s)
	}
	return strings.Join(names, ", ")
}
