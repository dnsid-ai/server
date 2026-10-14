// Command dnsid-conformance is the black-box acceptance runner for a DNSid
// registry. It reaches the target over HTTP the way a client does, runs the
// chosen suites and writes a report.
//
// Exit codes: 0 when nothing failed, 1 on any FAIL (or, with --release, any
// required scenario that did not PASS), 2 when the target was unreachable,
// 64 on bad flags.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/urfave/cli/v3"

	"github.com/dnsid-ai/server/buildinfo"
	"github.com/dnsid-ai/server/conformance"
)

const (
	exitOK          = 0
	exitFail        = 1
	exitUnreachable = 2
	exitUsage       = 64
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
	baseURL string
	suites  []string
	skip    []string
	release bool
	jsonOut string
	mdOut   string
}

func newApp() *cli.Command {
	var cfg config
	return &cli.Command{
		Name:    "dnsid-conformance",
		Usage:   "Check that a registry behaves as a DNSid registry",
		Version: buildinfo.Version + " (" + buildinfo.Commit + ")",
		// Errors are mapped to exit codes by run, not by os.Exit inside Run.
		ExitErrHandler: func(context.Context, *cli.Command, error) {},
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:        "base-url",
				Usage:       "origin of the reference API, such as http://localhost:8080",
				Sources:     cli.EnvVars("DNSID_CONFORMANCE_BASE_URL"),
				Destination: &cfg.baseURL,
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
				Name:        "json",
				Usage:       "write the JSON report to this file, or - for stdout",
				Sources:     cli.EnvVars("DNSID_CONFORMANCE_JSON"),
				Destination: &cfg.jsonOut,
			},
			&cli.StringFlag{
				Name:        "markdown",
				Usage:       "write the Markdown report to this file, or - for stdout (the default when no report is asked for)",
				Sources:     cli.EnvVars("DNSID_CONFORMANCE_MARKDOWN"),
				Destination: &cfg.mdOut,
			},
		},
		Action: func(ctx context.Context, cmd *cli.Command) error {
			if cmd.NArg() > 0 {
				return cli.Exit(fmt.Sprintf("unexpected argument %q", cmd.Args().First()), exitUsage)
			}
			return runConformance(ctx, cfg, cmd.Writer)
		},
	}
}

func runConformance(ctx context.Context, cfg config, stdout io.Writer) error {
	opts := conformance.Options{
		Target: conformance.Target{BaseURL: cfg.baseURL},
		Skip:   cfg.skip,
	}
	for _, name := range cfg.suites {
		suite, err := conformance.ParseSuite(name)
		if err != nil {
			return cli.Exit(err, exitUsage)
		}
		opts.Suites = append(opts.Suites, suite)
	}
	if cfg.jsonOut == "" && cfg.mdOut == "" {
		cfg.mdOut = "-"
	}

	report, err := conformance.Run(ctx, opts)
	if err != nil {
		return cli.Exit(err, exitUsage)
	}
	if err := writeReport(cfg.jsonOut, stdout, report.WriteJSON); err != nil {
		return cli.Exit(err, exitFail)
	}
	if err := writeReport(cfg.mdOut, stdout, report.WriteMarkdown); err != nil {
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

// writeReport sends one rendering of the report to dest: nothing when dest
// is empty, stdout for "-", otherwise the named file.
func writeReport(dest string, stdout io.Writer, write func(io.Writer) error) error {
	switch dest {
	case "":
		return nil
	case "-":
		return write(stdout)
	}
	f, err := os.Create(dest)
	if err != nil {
		return err
	}
	if err := write(f); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
