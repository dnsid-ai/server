package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/urfave/cli/v3"

	"github.com/dnsid-ai/server/buildinfo"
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
	listen  string
	store   string
	dataDir string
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
		},
		Action: func(ctx context.Context, _ *cli.Command) error {
			return serve(ctx, cfg)
		},
	}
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
		Handler:           newRouter(),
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

// healthResponse is the JSON body of GET /health. Readiness is the same
// endpoint until a readiness seam is wired.
type healthResponse struct {
	Status string            `json:"status"`
	Checks map[string]string `json:"checks"`
}

// versionResponse is the JSON body of GET /version.
type versionResponse struct {
	Version string `json:"version"`
	Commit  string `json:"commit"`
}

func newRouter() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, healthResponse{Status: "ok", Checks: map[string]string{}})
	})
	mux.HandleFunc("GET /version", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, versionResponse{Version: buildinfo.Version, Commit: buildinfo.Commit})
	})
	return mux
}

// writeJSON encodes v as the JSON body of a response with the given status.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
