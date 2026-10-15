// Command dnsid-conformance is the black-box acceptance runner for a DNSid
// registry. It reaches the target over HTTP the way a client does, runs the
// chosen suites and writes a report.
//
// Exit codes: 0 when nothing failed, 1 on any FAIL (or, with --release, any
// required scenario that did not PASS, or a report that could not be
// written), 2 when the target was unreachable, 64 on bad flags, 130 when
// interrupted.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/urfave/cli/v3"

	"github.com/dnsid-ai/server/buildinfo"
	"github.com/dnsid-ai/server/conformance"
	"github.com/dnsid-ai/server/conformance/scenarios"
)

const (
	exitOK          = 0
	exitFail        = 1
	exitUnreachable = 2
	exitUsage       = 64
	exitInterrupted = 130
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	os.Exit(run(ctx, os.Args, os.Stdout, os.Stderr))
}

// run executes the command and returns its exit code, so main and tests
// share one path.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	app := newApp()
	app.Writer = stdout
	app.ErrWriter = stderr
	err := app.Run(ctx, args)
	if err == nil {
		return exitOK
	}
	var coder cli.ExitCoder
	if errors.As(err, &coder) {
		if msg := err.Error(); msg != "" {
			fmt.Fprintln(stderr, "dnsid-conformance:", msg)
		}
		return coder.ExitCode()
	}
	fmt.Fprintln(stderr, "dnsid-conformance:", err)
	return exitUsage
}

type config struct {
	baseURL   string
	logURL    string
	apiKey    string
	caFile    string
	agentFQDN string
	resolver  string
	suites    []string
	skip      []string
	release   bool
	list      bool
	output    string
	format    string

	selfManagedDomain string
	selfManagedListen string
	selfManagedCADir  string
	newSelfManagedCA  bool
}

// The files --self-managed-ca-dir holds: the CA certificate, which the
// registry under test is pointed at, and its private key, which stays
// with the runner.
const (
	selfManagedCACertFile = "ca.pem"
	selfManagedCAKeyFile  = "ca-key.pem"
)

func newApp() *cli.Command {
	var cfg config
	return &cli.Command{
		Name:    "dnsid-conformance",
		Usage:   "Check that a registry behaves as a DNSid registry",
		Version: buildinfo.Version + " (" + buildinfo.Commit + ")",
		// Errors are mapped to exit codes by run, not by os.Exit inside Run,
		// and a usage error is printed once, by run, without the help text.
		ExitErrHandler: func(context.Context, *cli.Command, error) {},
		OnUsageError: func(_ context.Context, _ *cli.Command, err error, _ bool) error {
			return cli.Exit(err, exitUsage)
		},
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:        "base-url",
				Usage:       "origin of the reference API, such as http://localhost:8080",
				Sources:     cli.EnvVars("DNSID_CONFORMANCE_BASE_URL"),
				Destination: &cfg.baseURL,
			},
			&cli.StringFlag{
				Name:        "log-url",
				Usage:       "prefix of the registry's tiled log, overriding the one the agent's record names (default: the record's lr, or <base-url>/log without one)",
				Sources:     cli.EnvVars("DNSID_CONFORMANCE_LOG_URL"),
				Destination: &cfg.logURL,
			},
			&cli.StringFlag{
				Name:        "agent-fqdn",
				Usage:       "name of an agent the registry has published, read by the spec suite (default: one the core suite registers, when --base-url is given)",
				Sources:     cli.EnvVars("DNSID_CONFORMANCE_AGENT_FQDN"),
				Destination: &cfg.agentFQDN,
			},
			&cli.StringFlag{
				Name:        "resolver",
				Usage:       "host:port of the nameserver the spec suite reads the _dnsid record through, such as dnsid-server's --dns-listen (default: the system resolver)",
				Sources:     cli.EnvVars("DNSID_CONFORMANCE_RESOLVER"),
				Destination: &cfg.resolver,
			},
			&cli.StringFlag{
				Name:        "api-key",
				Usage:       "API key sent as a bearer token on every request; the auth suite needs an admin key",
				Sources:     cli.EnvVars("DNSID_CONFORMANCE_API_KEY"),
				Destination: &cfg.apiKey,
			},
			&cli.StringFlag{
				Name:        "ca-file",
				Usage:       "PEM file of certificates to trust for the target's TLS, beside the system's, such as the private CA of dnsid-devenv",
				Sources:     cli.EnvVars("DNSID_CONFORMANCE_CA_FILE"),
				Destination: &cfg.caFile,
			},
			&cli.StringSliceFlag{
				Name:        "suite",
				Usage:       fmt.Sprintf("suite to run, repeatable; one of %v (default: all)", conformance.Suites),
				Sources:     cli.EnvVars("DNSID_CONFORMANCE_SUITE"),
				Destination: &cfg.suites,
			},
			&cli.StringSliceFlag{
				Name:        "skip",
				Usage:       "scenario ID to leave out, repeatable",
				Sources:     cli.EnvVars("DNSID_CONFORMANCE_SKIP"),
				Destination: &cfg.skip,
			},
			&cli.BoolFlag{
				Name:        "release",
				Usage:       "fail the run when a required scenario did not PASS",
				Sources:     cli.EnvVars("DNSID_CONFORMANCE_RELEASE"),
				Destination: &cfg.release,
			},
			&cli.StringFlag{
				Name:        "self-managed-domain",
				Usage:       "domain the self-managed suite registers its agents below; the registry must be told to reach --self-managed-listen for names under it",
				Value:       "self-managed.example.test",
				Sources:     cli.EnvVars("DNSID_CONFORMANCE_SELF_MANAGED_DOMAIN"),
				Destination: &cfg.selfManagedDomain,
			},
			&cli.StringFlag{
				Name:        "self-managed-listen",
				Usage:       "address the self-managed suite hosts its agents' operational keys on over HTTPS",
				Value:       "127.0.0.1:20443",
				Sources:     cli.EnvVars("DNSID_CONFORMANCE_SELF_MANAGED_LISTEN"),
				Destination: &cfg.selfManagedListen,
			},
			&cli.StringFlag{
				Name:        "self-managed-ca-dir",
				Usage:       "directory holding the throwaway CA (" + selfManagedCACertFile + ", " + selfManagedCAKeyFile + ") that signs the self-managed suite's host; the registry must trust " + selfManagedCACertFile + " (default: the suite's hosting scenarios report a precondition)",
				Sources:     cli.EnvVars("DNSID_CONFORMANCE_SELF_MANAGED_CA_DIR"),
				Destination: &cfg.selfManagedCADir,
			},
			&cli.BoolFlag{
				Name:        "new-self-managed-ca",
				Usage:       "write a fresh throwaway CA into --self-managed-ca-dir and exit without touching the target; run it before starting the registry",
				Destination: &cfg.newSelfManagedCA,
			},
			&cli.BoolFlag{
				Name:        "list",
				Usage:       "list the scenarios of the chosen suites, with their steps, and exit without running them",
				Destination: &cfg.list,
			},
			&cli.StringFlag{
				Name:        "output",
				Aliases:     []string{"o"},
				Usage:       "write the report to this file instead of stdout",
				Sources:     cli.EnvVars("DNSID_CONFORMANCE_OUTPUT"),
				Destination: &cfg.output,
			},
			&cli.StringFlag{
				Name:        "format",
				Usage:       fmt.Sprintf("report format, one of %v; pretty uses colour when stdout is a terminal", conformance.Formats),
				Value:       string(conformance.FormatPretty),
				Sources:     cli.EnvVars("DNSID_CONFORMANCE_FORMAT"),
				Destination: &cfg.format,
			},
		},
		Action: func(ctx context.Context, cmd *cli.Command) error {
			if cmd.NArg() > 0 {
				return cli.Exit(fmt.Sprintf("unexpected argument %q", cmd.Args().First()), exitUsage)
			}
			return runConformance(ctx, cfg, cmd)
		},
	}
}

func runConformance(ctx context.Context, cfg config, cmd *cli.Command) error {
	stdout := cmd.Writer
	if cfg.newSelfManagedCA {
		return writeSelfManagedCA(cfg.selfManagedCADir, stdout)
	}
	if !cfg.list {
		if err := checkBaseURL(cfg.baseURL); err != nil {
			return cli.Exit(err, exitUsage)
		}
		logURL, err := resolveLogURL(cfg.logURL)
		if err != nil {
			return cli.Exit(err, exitUsage)
		}
		cfg.logURL = logURL
	}
	httpClient, err := clientWithCA(cfg.caFile)
	if err != nil {
		return cli.Exit(err, exitUsage)
	}
	opts := conformance.Options{
		Target:    conformance.Target{BaseURL: cfg.baseURL, LogURL: cfg.logURL, APIKey: cfg.apiKey, AgentFQDN: cfg.agentFQDN, Resolver: cfg.resolver, HTTPClient: httpClient},
		Skip:      cfg.skip,
		Scenarios: scenarios.All(),
	}
	for _, name := range cfg.suites {
		suite, err := conformance.ParseSuite(name)
		if err != nil {
			return cli.Exit(err, exitUsage)
		}
		opts.Suites = append(opts.Suites, suite)
	}
	format, err := conformance.ParseFormat(cfg.format)
	if err != nil {
		return cli.Exit(err, exitUsage)
	}

	if cfg.list {
		list, err := conformance.List(opts.Suites, opts.Scenarios)
		if err != nil {
			return cli.Exit(err, exitUsage)
		}
		err = writeReport(cfg.output, stdout, "scenario list", func(w io.Writer, color bool) error {
			return conformance.WriteList(w, list, format, color)
		})
		if err != nil {
			return cli.Exit(err, exitFail)
		}
		return nil
	}

	if cfg.agentFQDN == "" && cfg.baseURL != "" && wantsSuite(opts.Suites, conformance.SuiteSpec) {
		// The core suite's agent code hands the spec suite an agent: one
		// registered and activated through the reference API. A registry
		// without that API gets the missing_agent_fqdn precondition on
		// the scenarios that need one.
		fqdn, err := scenarios.ProvisionAgent(ctx, &opts.Target)
		if err != nil {
			fmt.Fprintf(cmd.ErrWriter, "dnsid-conformance: no agent for the spec suite: %v\n", err)
		} else {
			opts.Target.AgentFQDN = fqdn
		}
	}
	host, closeHost, err := selfManagedHost(cfg, opts.Suites)
	if err != nil {
		return cli.Exit(err, exitUsage)
	}
	defer closeHost()
	opts.Target.SelfManaged = host

	report, err := conformance.Run(ctx, opts)
	if errors.Is(err, context.Canceled) {
		return cli.Exit("interrupted", exitInterrupted)
	}
	if err != nil {
		return cli.Exit(err, exitUsage)
	}
	if err := writeReport(cfg.output, stdout, "report", func(w io.Writer, color bool) error {
		return report.Write(w, format, color)
	}); err != nil {
		return cli.Exit(err, exitFail)
	}

	// A FAIL means the target is wrong, which outranks everything. An
	// unreachable target is reported before the release check so a caller
	// waiting for the target to come up can tell the two apart.
	switch {
	case report.Failed():
		return cli.Exit("", exitFail)
	case report.Unreachable():
		return cli.Exit("target unreachable", exitUnreachable)
	case cfg.release && len(report.RequiredNotPassed()) > 0:
		return cli.Exit(fmt.Sprintf("%d required scenario(s) did not pass", len(report.RequiredNotPassed())), exitFail)
	}
	return nil
}

// writeSelfManagedCA generates a throwaway CA and writes it into dir,
// which must be given, as --new-self-managed-ca asks.
func writeSelfManagedCA(dir string, stdout io.Writer) error {
	if dir == "" {
		return cli.Exit("--new-self-managed-ca needs --self-managed-ca-dir", exitUsage)
	}
	ca, err := conformance.NewSelfManagedCA()
	if err != nil {
		return cli.Exit(err, exitFail)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return cli.Exit(err, exitFail)
	}
	certPath := filepath.Join(dir, selfManagedCACertFile)
	if err := conformance.WriteSelfManagedCA(ca, certPath, filepath.Join(dir, selfManagedCAKeyFile)); err != nil {
		return cli.Exit(err, exitFail)
	}
	_, err = fmt.Fprintf(stdout, "self-managed CA written to %q; start the registry trusting %s\n", dir, certPath)
	return err
}

// selfManagedHost is what the self-managed suite will host its agents
// with: the domain always, and, when the suite is among those to run and
// --self-managed-ca-dir was given, the CA loaded from there and a
// listener on --self-managed-listen. Without a CA directory the suite's
// hosting scenarios report a precondition rather than fail. The returned
// function closes the listener if the suite left it open.
func selfManagedHost(cfg config, suites []conformance.Suite) (conformance.SelfManagedHost, func(), error) {
	host := conformance.SelfManagedHost{Domain: cfg.selfManagedDomain}
	noop := func() {}
	if cfg.selfManagedCADir == "" || (len(suites) > 0 && !slices.Contains(suites, conformance.SuiteSelfManaged)) {
		return host, noop, nil
	}
	ca, err := conformance.LoadSelfManagedCA(filepath.Join(cfg.selfManagedCADir, selfManagedCACertFile), filepath.Join(cfg.selfManagedCADir, selfManagedCAKeyFile))
	if err != nil {
		return host, noop, fmt.Errorf("--self-managed-ca-dir: %w", err)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", cfg.selfManagedListen)
	if err != nil {
		return host, noop, fmt.Errorf("--self-managed-listen: %w", err)
	}
	host.CA, host.Listener = ca, ln
	return host, func() { _ = ln.Close() }, nil
}

// clientWithCA is the HTTP client the target is reached with when
// --ca-file names certificates to trust: the harness's own timeout, the
// system's roots plus the file's. Nil, meaning the harness's default
// client, when no file is named.
func clientWithCA(path string) (*http.Client, error) {
	if path == "" {
		return nil, nil
	}
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("--ca-file: %w", err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("--ca-file %q holds no certificate", path)
	}
	return &http.Client{
		Timeout:   conformance.DefaultTimeout,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}},
	}, nil
}

// checkBaseURL rejects a base URL the client could not use, so a typo is
// a usage error rather than an unreachable target that CI keeps retrying.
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

// resolveLogURL validates --log-url, an override of the log prefix the
// agent's record names in lr; empty means the record decides, or
// <base-url>/log when there is no record. The result has no trailing
// slash, since resources are found by appending "/checkpoint" and the
// like.
func resolveLogURL(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("--log-url: %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("--log-url %q must be an http or https URL prefix such as http://localhost:8080/log", raw)
	}
	return strings.TrimRight(raw, "/"), nil
}

// writeReport renders to stdout, or to the file named by dest when it is
// not empty or "-", in which case stdout gets one line saying what was
// written where and how large it is. Colour is offered only when the
// destination is stdout, stdout is a terminal and NO_COLOR is unset.
func writeReport(dest string, stdout io.Writer, what string, write func(w io.Writer, color bool) error) error {
	if dest == "" || dest == "-" {
		return write(stdout, isTerminal(stdout) && os.Getenv("NO_COLOR") == "")
	}
	f, err := os.Create(dest)
	if err != nil {
		return err
	}
	cw := &countingWriter{w: f}
	if err := write(cw, false); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "%s written to %q (%s)\n", what, dest, humanSize(cw.n))
	return err
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// humanSize renders a byte count as B, kB or MB, decimal units with one
// decimal place.
func humanSize(n int64) string {
	switch {
	case n >= 1_000_000:
		return fmt.Sprintf("%.1f MB", float64(n)/1_000_000)
	case n >= 1_000:
		return fmt.Sprintf("%.1f kB", float64(n)/1_000)
	}
	return fmt.Sprintf("%d B", n)
}

// isTerminal reports whether w is a character device such as a terminal.
func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

// wantsSuite reports whether the run includes the suite: named, or every
// suite when none is named.
func wantsSuite(suites []conformance.Suite, want conformance.Suite) bool {
	return len(suites) == 0 || slices.Contains(suites, want)
}
