package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/urfave/cli/v3"

	"github.com/dnsid-ai/server/buildinfo"
	"github.com/dnsid-ai/server/server"
)

// Store profiles. The local profile is in-memory with a state.json
// projection; the self-hosted profile is SQLite on the data volume.
const (
	storeMemory = "memory"
	storeSQLite = "sqlite"
)

// defaultListen binds every interface because the container does not
// terminate TLS and sits behind the operator's ingress or the local harness.
const defaultListen = ":8080"

// defaultDataDir is the one persistent volume: store, log and key material.
const defaultDataDir = "/data"

type serveConfig struct {
	listen                 string
	store                  string
	dataDir                string
	allowInsecureAnonymous bool
}

func serveCommand() *cli.Command {
	var cfg serveConfig
	return &cli.Command{
		Name:  "serve",
		Usage: "serve the registry API",
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:        "listen",
				Usage:       "listen address",
				Value:       defaultListen,
				Sources:     cli.EnvVars("DNSID_LISTEN"),
				Destination: &cfg.listen,
			},
			&cli.StringFlag{
				Name:        "store",
				Usage:       "store profile: memory (local) or sqlite (self-hosted)",
				Value:       storeMemory,
				Sources:     cli.EnvVars("DNSID_STORE"),
				Destination: &cfg.store,
			},
			&cli.StringFlag{
				Name:        "data",
				Usage:       "data directory on the persistent volume",
				Value:       defaultDataDir,
				Sources:     cli.EnvVars("DNSID_DATA"),
				Destination: &cfg.dataDir,
			},
			&cli.BoolFlag{
				Name:        "allow-insecure-anonymous",
				Usage:       "treat every API request as an admin; local profile only",
				Sources:     cli.EnvVars("DNSID_ALLOW_INSECURE_ANONYMOUS"),
				Destination: &cfg.allowInsecureAnonymous,
			},
		},
		Action: func(ctx context.Context, _ *cli.Command) error {
			return serve(ctx, cfg)
		},
	}
}

// deps picks the concrete dependencies the flags select. It is the one
// place that knows every package; serve hands its result to server.New.
func deps(cfg serveConfig) server.Deps {
	var d server.Deps
	if cfg.allowInsecureAnonymous {
		log.Printf("warning: --allow-insecure-anonymous is set, every API request is treated as an admin")
		d.Authenticator = server.Anonymous{}
	}
	return d
}

func serve(ctx context.Context, cfg serveConfig) error {
	switch cfg.store {
	case storeMemory:
	case storeSQLite:
		return errors.New("--store=sqlite is not implemented yet; use --store=memory")
	default:
		return fmt.Errorf("unknown --store %q (want %s or %s)", cfg.store, storeMemory, storeSQLite)
	}

	log.Printf("dnsid-server %s listening on %s (store=%s)", buildinfo.Version, cfg.listen, cfg.store)
	httpSrv := &http.Server{
		Addr:              cfg.listen,
		Handler:           server.New(deps(cfg)),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       time.Minute,
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- httpSrv.ListenAndServe() }()
	select {
	case err := <-serveErr:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return httpSrv.Shutdown(shutdownCtx)
	}
}
