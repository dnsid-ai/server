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
