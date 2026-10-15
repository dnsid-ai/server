// Command dnsid-devenv runs a complete DNSid environment on one machine
// for developing against: dnsid-server on the SQLite store with its local
// nameserver, a private CA, and a TLS front that terminates HTTPS for the
// registry's base URL, the entity's name and every agent's name, plus a
// resolver that answers for those names and forwards _dnsid queries to the
// server's nameserver. Everything lives in one state directory. The server
// itself never does TLS; the front does, in a separate process of this
// command.
//
// up starts it, down stops it, env prints the values the DNSid SDKs and
// the conformance runner read from the environment, reset stops it and
// wipes the state.
//
// Exit codes: 0 on success, 1 when something failed, 64 on bad flags or
// arguments, 130 when interrupted.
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
)

const (
	exitOK          = 0
	exitFail        = 1
	exitUsage       = 64
	exitInterrupted = 130
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	os.Exit(run(ctx, os.Args, os.Stdout, os.Stderr))
}

// run executes the command and turns its error into an exit code, so main
// and tests share one path.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	app := newApp()
	app.Writer = stdout
	app.ErrWriter = stderr
	err := app.Run(ctx, args)
	if err == nil {
		return exitOK
	}
	var coder cli.ExitCoder
	switch {
	case errors.Is(err, context.Canceled):
		fmt.Fprintln(stderr, "dnsid-devenv: interrupted")
		return exitInterrupted
	case errors.As(err, &coder):
		if msg := err.Error(); msg != "" {
			fmt.Fprintln(stderr, "dnsid-devenv:", msg)
		}
		return coder.ExitCode()
	}
	fmt.Fprintln(stderr, "dnsid-devenv:", err)
	return exitFail
}

// usageError turns a flag or argument the library could not parse into
// the usage exit code. It is set on the root and on every command, since
// the library consults only the command the error happened in.
func usageError(_ context.Context, _ *cli.Command, err error, _ bool) error {
	return cli.Exit(err, exitUsage)
}

func newApp() *cli.Command {
	var stateDir string
	commands := []*cli.Command{
		upCommand(&stateDir),
		downCommand(&stateDir),
		envCommand(&stateDir),
		resetCommand(&stateDir),
		frontCommand(&stateDir),
	}
	for _, c := range commands {
		c.OnUsageError = usageError
	}
	return &cli.Command{
		Name:    "dnsid-devenv",
		Usage:   "Run a complete DNSid environment on this machine",
		Version: buildinfo.Version + " (" + buildinfo.Commit + ")",
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:        "state",
				Usage:       "state directory: the server's data, the CA and certificates, the admin key, pid and log files (default: $XDG_STATE_HOME/dnsid-devenv, else ~/.dnsid-devenv)",
				Sources:     cli.EnvVars("DNSID_DEVENV_STATE"),
				Destination: &stateDir,
			},
		},
		Commands: commands,
		// Errors are mapped to exit codes by run, not by os.Exit inside
		// Run, and a usage error is printed once, by run, without the
		// help text.
		ExitErrHandler: func(context.Context, *cli.Command, error) {},
		OnUsageError:   usageError,
		Action: func(_ context.Context, cmd *cli.Command) error {
			if cmd.NArg() > 0 {
				return cli.Exit(fmt.Sprintf("unknown command %q", cmd.Args().First()), exitUsage)
			}
			return cli.Exit("usage: dnsid-devenv [--state DIR] up|down|env|reset", exitUsage)
		},
	}
}
