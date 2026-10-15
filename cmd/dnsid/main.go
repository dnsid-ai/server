// Command dnsid operates one agent against any registry that speaks the
// reference contract: register it, read its status, answer its challenge,
// list its events, retire or revoke it. The operational key lives in a key
// file dnsid-go reads and writes; the registry is reached through the
// generated client.
//
// Exit codes: 0 on success, 1 when the registry refused the request (its
// error code and message are printed) or something local failed, 2 when
// the registry could not be reached, 64 on bad flags or arguments, 130
// when interrupted.
package main

import (
	"context"
	"encoding/json"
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
	exitUnreachable = 2
	exitUsage       = 64
	exitInterrupted = 130
)

// defaultKeyFile is where register writes the operational key and
// challenge reads it when --key-file and DNSID_KEY_FILE are unset.
const defaultKeyFile = "dnsid-key.json"

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	os.Exit(run(ctx, os.Args, os.Stdout, os.Stderr))
}

// config is what every command needs: the registry, how to authenticate,
// where the key is and how to print.
type config struct {
	registry string
	apiKey   string
	keyFile  string
	json     bool
}

// run executes the command and turns its error into an exit code, so main
// and tests share one path. An API error is printed with its code and
// message; with --json it is printed as the registry's error document on
// stdout, so a script reads one JSON value whatever happened.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var cfg config
	app := newApp(&cfg)
	app.Writer = stdout
	app.ErrWriter = stderr
	err := app.Run(ctx, args)
	if err == nil {
		return exitOK
	}
	var api *apiError
	var unreachable *unreachableError
	var coder cli.ExitCoder
	switch {
	case errors.As(err, &api):
		return report(cfg, stdout, stderr, api.Code, api.Message, exitFail)
	case errors.As(err, &unreachable):
		return report(cfg, stdout, stderr, "unreachable", unreachable.Error(), exitUnreachable)
	case errors.Is(err, context.Canceled):
		fmt.Fprintln(stderr, "dnsid: interrupted")
		return exitInterrupted
	case errors.As(err, &coder):
		if msg := err.Error(); msg != "" {
			fmt.Fprintln(stderr, "dnsid:", msg)
		}
		return coder.ExitCode()
	}
	fmt.Fprintln(stderr, "dnsid:", err)
	return exitFail
}

// report prints a failure the registry or the network produced, as text
// on stderr or, with --json, as an error document on stdout.
func report(cfg config, stdout, stderr io.Writer, code, message string, exit int) int {
	if cfg.json {
		if err := writeJSON(stdout, map[string]string{"error": code, "message": message}); err != nil {
			fmt.Fprintln(stderr, "dnsid:", err)
		}
		return exit
	}
	fmt.Fprintf(stderr, "dnsid: %s: %s\n", code, message)
	return exit
}

// writeJSON prints v indented, one value per invocation.
func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// usageError turns a flag or argument the library could not parse into
// the usage exit code. It is set on the root and on every command, since
// the library consults only the command the error happened in.
func usageError(_ context.Context, _ *cli.Command, err error, _ bool) error {
	return cli.Exit(err, exitUsage)
}

func newApp(cfg *config) *cli.Command {
	commands := []*cli.Command{
		registerCommand(cfg),
		statusCommand(cfg),
		challengeCommand(cfg),
		eventsCommand(cfg),
		retireCommand(cfg),
		revokeCommand(cfg),
	}
	for _, c := range commands {
		c.OnUsageError = usageError
	}
	return &cli.Command{
		Name:    "dnsid",
		Usage:   "Operate an agent against a DNSid registry",
		Version: buildinfo.Version + " (" + buildinfo.Commit + ")",
		// Errors are mapped to exit codes by run, not by os.Exit inside
		// Run, and a usage error is printed once, by run, without the
		// help text.
		ExitErrHandler: func(context.Context, *cli.Command, error) {},
		OnUsageError:   usageError,
		// The flags below are not Local, so they are accepted before and
		// after the command name.
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:        "registry",
				Usage:       "origin of the registry's reference API, such as http://localhost:8080",
				Sources:     cli.EnvVars("DNSID_REGISTRY"),
				Destination: &cfg.registry,
			},
			&cli.StringFlag{
				Name:        "api-key",
				Usage:       "API key sent as a bearer token on every request",
				Sources:     cli.EnvVars("DNSID_API_KEY"),
				Destination: &cfg.apiKey,
			},
			&cli.StringFlag{
				Name:        "key-file",
				Usage:       "the agent's operational key, written by register and read by challenge",
				Value:       defaultKeyFile,
				Sources:     cli.EnvVars("DNSID_KEY_FILE"),
				Destination: &cfg.keyFile,
			},
			&cli.BoolFlag{
				Name:        "json",
				Usage:       "print the registry's documents as JSON instead of text",
				Sources:     cli.EnvVars("DNSID_JSON"),
				Destination: &cfg.json,
			},
		},
		Commands: commands,
		Action: func(_ context.Context, cmd *cli.Command) error {
			if cmd.NArg() > 0 {
				return cli.Exit(fmt.Sprintf("unknown command %q; run dnsid --help", cmd.Args().First()), exitUsage)
			}
			return cli.Exit("usage: dnsid [--registry URL] [--api-key KEY] [--key-file FILE] [--json] COMMAND; run dnsid --help", exitUsage)
		},
	}
}
