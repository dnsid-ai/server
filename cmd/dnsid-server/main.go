// Command dnsid-server runs the Open DNSid Server.
//
// It is the default command of the published container image. The serve
// subcommand reads one configuration file, named by --config or
// DNSID_CONFIG (ADR 0003); without one it runs the local profile, which
// needs no secrets to start.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/urfave/cli/v3"

	"github.com/dnsid-ai/server/buildinfo"
)

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := newApp().Run(ctx, os.Args); err != nil {
		slog.Error("dnsid-server failed", "error", err)
		os.Exit(1)
	}
}

func newApp() *cli.Command {
	return &cli.Command{
		Name:    "dnsid-server",
		Usage:   "Run the Open DNSid Server",
		Version: buildinfo.Version + " (" + buildinfo.Commit + ")",
		Commands: []*cli.Command{
			serveCommand(),
		},
		Action: func(context.Context, *cli.Command) error {
			return cli.Exit("usage: dnsid-server serve [flags]", 1)
		},
	}
}
