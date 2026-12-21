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

// Command dnsid-conformance is the black-box acceptance runner for a DNSid
// registry. It reaches the target over HTTP and DNS the way a client does
// and runs the conformance feature files under godog, whose flags and
// formats it exposes as its own.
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
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/cucumber/godog"
	"github.com/cucumber/godog/colors"
	dnsid "github.com/dnsid-ai/dnsid-go"

	"github.com/dnsid-ai/server/buildinfo"
	"github.com/dnsid-ai/server/conformance"
	"github.com/dnsid-ai/server/conformance/tui"
)

const exitUsage = 2

// recordWait bounds how long the runner waits for a just-registered
// agent's record to appear at the resolver: a nameserver loads a newly
// written zone with a delay, two seconds for CoreDNS under compose.yaml.
const recordWait = 10 * time.Second

// httpClient is the run's HTTP client, nil for the default. Only tests set
// it, to reach a stub's TLS front on the record's hosts.
var httpClient *http.Client

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run executes the command and returns its exit code, so main and tests
// share one path. Flags are godog's, plus --base-url, --token,
// --admin-token, --zone, --apex-zone, --agent-fqdn, --resolver, --tui and
// --version; a first argument of explore runs that subcommand instead.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "explore" {
		return explore(args[1:], stderr)
	}
	opts := godog.Options{Format: conformance.FormatPretty, Output: colors.Colored(stdout), FS: conformance.Features, Strict: true}
	set := flag.NewFlagSet("dnsid-conformance", flag.ContinueOnError)
	set.SetOutput(stderr)
	set.Usage = func() {
		fmt.Fprintf(stderr, "usage: dnsid-conformance --base-url URL [--resolver HOST:PORT] [flags] [suite ...]\n       dnsid-conformance --agent-fqdn NAME --resolver HOST:PORT [flags] [spec]\n       dnsid-conformance explore --base-url URL [flags]\n\nSuites, in the order a target adopts them: %s. None means every suite that has scenarios and that the flags reach: spec needs --resolver, the others --base-url.\n\n", join(conformance.Suites))
		set.PrintDefaults()
	}
	godog.BindFlags("", set, &opts)
	baseURL := set.String("base-url", "", "origin of the reference API, such as http://localhost:8080")
	token := set.String("token", "", "the registry's token, sent as Authorization: Bearer on every request to --base-url")
	adminToken := set.String("admin-token", "", "the registry's admin token, sent only by the scenarios that need admin; absent, they are skipped")
	zone := set.String("zone", "test", "a zone the registry holds, under which the runner registers its agents at random names")
	apexZone := set.String("apex-zone", "", "a zone the registry holds whose own name the apex scenarios register; absent, they are skipped")
	agentFQDN := set.String("agent-fqdn", "", "an agent the registry has published, for the spec suite; without it the runner registers one through --base-url")
	resolver := set.String("resolver", "", "nameserver the runner resolves through, as host:port, such as 127.0.0.1:15353; needed for spec and SDK-managed key rotation")
	version := set.Bool("version", false, "print the version and exit")
	stepThrough := set.Bool("tui", false, "step through the run at the terminal, showing each request, the server's state and, with --resolver, the agent's DNS records")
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
	if !opts.ShowStepDefinitions {
		if err := checkFlags(*baseURL, *agentFQDN, *resolver); err != nil {
			fmt.Fprintln(stderr, "dnsid-conformance:", err)
			return exitUsage
		}
	}
	paths, err := suitePaths(set.Args(), *baseURL != "" || opts.ShowStepDefinitions, *resolver != "" || opts.ShowStepDefinitions)
	if err != nil {
		fmt.Fprintln(stderr, "dnsid-conformance:", err)
		return exitUsage
	}
	opts.Paths = paths
	target := &conformance.Target{BaseURL: *baseURL, Token: *token, AdminToken: *adminToken, Zone: *zone, ApexZone: *apexZone, Resolver: *resolver, HTTPClient: httpClient}
	if slices.Contains(paths, conformance.SuiteSpec.Path()) && !opts.ShowStepDefinitions {
		target.Record = specRecord(context.Background(), target, *agentFQDN)
	}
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

// specRecord is the record the spec suite runs against: the named
// agent's, or, when none was named, that of an agent registered now
// through the reference API, which is how this server hands an agent
// over. The lookup waits recordWait for the record to appear, and a
// registration that fails is kept as the record's error for the spec
// scenarios to report.
func specRecord(ctx context.Context, target *conformance.Target, agent string) *conformance.AgentRecord {
	if agent == "" {
		registered, err := conformance.RegisterAgent(ctx, target)
		if err != nil {
			return &conformance.AgentRecord{Err: fmt.Errorf("registering an agent for the spec suite: %w", err)}
		}
		agent = registered
	}
	ctx, cancel := context.WithTimeout(ctx, recordWait)
	defer cancel()
	return target.ResolveRecord(ctx, agent)
}

// suitePaths turns the suites named on the command line into the feature
// directories godog runs, in the order given, each of which must exist,
// have scenarios and be reachable by the flags: the spec suite needs a
// resolver, the others a base URL. No names means every suite that has
// scenarios and that the flags reach, in table order.
func suitePaths(names []string, hasBaseURL, hasResolver bool) ([]string, error) {
	reachable := func(s conformance.Suite) bool {
		if s == conformance.SuiteSpec {
			return hasResolver
		}
		return hasBaseURL
	}
	var paths []string
	if len(names) == 0 {
		for _, s := range conformance.Suites {
			if _, err := fs.Stat(conformance.Features, s.Path()); err == nil && reachable(s) {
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
		if !reachable(s) {
			if s == conformance.SuiteSpec {
				return nil, fmt.Errorf("suite %q needs --resolver", name)
			}
			return nil, fmt.Errorf("suite %q needs --base-url", name)
		}
		paths = append(paths, s.Path())
	}
	return paths, nil
}

// checkFlags rejects flags the runner cannot use, so a typo is a usage
// error and not a run that fails every scenario. The runner needs a base
// URL, or an agent name with a resolver for the spec suite alone; an
// agent name needs a resolver to look it up through, and a resolver
// needs an agent to look up or a base URL to register one.
func checkFlags(baseURL, agentFQDN, resolver string) error {
	if agentFQDN != "" {
		if _, err := dnsid.NormalizeFQDN(agentFQDN); err != nil {
			return fmt.Errorf("--agent-fqdn %q is not a DNS name: %w", agentFQDN, err)
		}
		if resolver == "" {
			return errors.New("--agent-fqdn needs --resolver to look the record up through")
		}
	}
	if resolver != "" {
		if _, _, err := net.SplitHostPort(resolver); err != nil {
			return fmt.Errorf("--resolver %q must be a nameserver as host:port, such as 127.0.0.1:15353", resolver)
		}
		if agentFQDN == "" && baseURL == "" {
			return errors.New("--resolver needs --agent-fqdn to look up, or --base-url to register an agent through")
		}
	}
	if baseURL == "" {
		if agentFQDN != "" {
			return nil
		}
		return errors.New("--base-url is required, or --agent-fqdn with --resolver for the spec suite alone")
	}
	return checkBaseURL(baseURL)
}

// checkBaseURL rejects a base URL the client cannot use.
func checkBaseURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("--base-url: %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("--base-url %q must be an http or https origin such as http://localhost:8080", raw)
	}
	return nil
}

// explore runs the explore subcommand, which browses the target's
// transparency log at the terminal.
func explore(args []string, stderr io.Writer) int {
	set := flag.NewFlagSet("dnsid-conformance explore", flag.ContinueOnError)
	set.SetOutput(stderr)
	set.Usage = func() {
		fmt.Fprintf(stderr, "usage: dnsid-conformance explore --base-url URL [--agent-fqdn NAME] [--log-ref LR] [flags]\n       dnsid-conformance explore --resolver HOST:PORT --log-ref LR [flags]\n\nBrowses the registry's transparency log: the checkpoint and its verdict, and every entry replayed stream by stream.\n\n")
		set.PrintDefaults()
	}
	baseURL := set.String("base-url", "", "origin of the reference API, such as http://localhost:8080")
	token := set.String("token", "", "the registry's token, sent as Authorization: Bearer on every request to --base-url")
	resolver := set.String("resolver", "", "nameserver the log's host is resolved through, as host:port; without --base-url the log is fetched at its published URL")
	agentFQDN := set.String("agent-fqdn", "", "an agent whose entries the list starts filtered to, and whose status names the log")
	logRef := set.String("log-ref", "", "the log reference to read, such as c2sp-tlog:public:https://log.example/tlog#stream; absent, an agent's status names it")
	if err := set.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return exitUsage
	}
	if err := checkExploreFlags(*baseURL, *resolver, *logRef); err != nil {
		fmt.Fprintln(stderr, "dnsid-conformance:", err)
		return exitUsage
	}
	target := &conformance.Target{BaseURL: *baseURL, Token: *token, Resolver: *resolver}
	return tui.Explore(tui.ExploreOptions{Target: target, LogRef: *logRef, Agent: *agentFQDN, Stderr: stderr})
}

// checkExploreFlags rejects flags explore cannot use: it needs a base URL,
// or a log reference and a resolver to fetch it through.
func checkExploreFlags(baseURL, resolver, logRef string) error {
	if resolver != "" {
		if _, _, err := net.SplitHostPort(resolver); err != nil {
			return fmt.Errorf("--resolver %q must be a nameserver as host:port, such as 127.0.0.1:15353", resolver)
		}
	}
	if baseURL == "" {
		if resolver == "" || logRef == "" {
			return errors.New("--base-url is required, or --log-ref with --resolver")
		}
		return nil
	}
	return checkBaseURL(baseURL)
}

func join(suites []conformance.Suite) string {
	names := make([]string, len(suites))
	for i, s := range suites {
		names[i] = string(s)
	}
	return strings.Join(names, ", ")
}
