package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"time"

	"github.com/urfave/cli/v3"

	"github.com/dnsid-ai/server/buildinfo"
	"github.com/dnsid-ai/server/dnsserver"
	"github.com/dnsid-ai/server/registry"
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

// issuerKeyFile is where the OIDC issuer key lives under the data
// directory. Other long-lived keys (entity, log) join it in keys/.
const issuerKeyFile = "keys/oidc-issuer.pem"

type serveConfig struct {
	listen                 string
	store                  string
	dataDir                string
	baseURL                string
	allowInsecureAnonymous bool
	dnsListen              string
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
			&cli.StringFlag{
				Name:        "base-url",
				Usage:       "public origin of this server and its OIDC issuer, such as https://registry.example (default: http://localhost:<port> from --listen)",
				Sources:     cli.EnvVars("DNSID_BASE_URL"),
				Destination: &cfg.baseURL,
			},
			&cli.BoolFlag{
				Name:        "allow-insecure-anonymous",
				Usage:       "treat every API request as an admin; local profile only",
				Sources:     cli.EnvVars("DNSID_ALLOW_INSECURE_ANONYMOUS"),
				Destination: &cfg.allowInsecureAnonymous,
			},
			&cli.StringFlag{
				Name:        "dns-listen",
				Usage:       "address of the local nameserver that serves the memory profile's _dnsid records; off when empty",
				Sources:     cli.EnvVars("DNSID_DNS_LISTEN"),
				Destination: &cfg.dnsListen,
			},
		},
		Action: func(ctx context.Context, _ *cli.Command) error {
			return serve(ctx, cfg)
		},
	}
}

// deps picks the concrete dependencies the flags select. It is the one
// place that knows every package; serve adds the base URL and the issuer
// key it resolved and hands the result to server.New.
func deps(cfg serveConfig) server.Deps {
	var d server.Deps
	if cfg.allowInsecureAnonymous {
		log.Printf("warning: --allow-insecure-anonymous is set, every API request is treated as an admin")
		d.Authenticator = server.Anonymous{}
	}
	return d
}

// serve runs the HTTP server, and the local nameserver when asked for
// one, until ctx is cancelled or a listener fails.
func serve(ctx context.Context, cfg serveConfig) error {
	if cfg.dnsListen != "" && cfg.store != storeMemory {
		return fmt.Errorf("--dns-listen serves the memory profile's records; it needs --store=%s", storeMemory)
	}
	switch cfg.store {
	case storeMemory:
	case storeSQLite:
		return errors.New("--store=sqlite is not implemented yet; use --store=memory")
	default:
		return fmt.Errorf("unknown --store %q (want %s or %s)", cfg.store, storeMemory, storeSQLite)
	}

	baseURL, err := resolveBaseURL(cfg.baseURL, cfg.listen)
	if err != nil {
		return err
	}
	issuerKey, err := loadOrCreateRSAKey(filepath.Join(cfg.dataDir, issuerKeyFile))
	if err != nil {
		return fmt.Errorf("loading the OIDC issuer key: %w", err)
	}

	d := deps(cfg)
	d.BaseURL = baseURL
	d.IssuerKey = issuerKey

	// The memory provider is the memory profile's DNSProvider. Nothing
	// hands it records yet; step 4.4 publishes on each transition.
	provider := &registry.MemoryDNSProvider{}
	closeNameserver := func() error { return nil }
	if cfg.dnsListen != "" {
		ns, err := dnsserver.Listen(ctx, dnsserver.Config{Addr: cfg.dnsListen, Records: provider})
		if err != nil {
			return err
		}
		closeNameserver = ns.Close
		log.Printf("dnsid-server nameserver listening on %s", ns.Addr())
	}

	log.Printf("dnsid-server %s listening on %s (store=%s base-url=%s)", buildinfo.Version, cfg.listen, cfg.store, baseURL)
	httpSrv := &http.Server{
		Addr:              cfg.listen,
		Handler:           server.New(d),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       time.Minute,
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- httpSrv.ListenAndServe() }()
	select {
	case err := <-serveErr:
		return errors.Join(err, closeNameserver())
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return errors.Join(httpSrv.Shutdown(shutdownCtx), closeNameserver())
	}
}

// resolveBaseURL validates the operator's --base-url, or derives one from
// the listen address when none was given. The result is an origin: scheme
// and host only, no path, no trailing slash, because OIDC discovery lives at
// a fixed path under it and the DNSid SDKs reject an issuer with a trailing
// slash.
func resolveBaseURL(raw, listen string) (string, error) {
	if raw == "" {
		return defaultBaseURL(listen)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid --base-url %q: %w", raw, err)
	}
	switch {
	case u.Scheme != "http" && u.Scheme != "https":
		return "", fmt.Errorf("invalid --base-url %q: scheme must be http or https", raw)
	case u.Host == "":
		return "", fmt.Errorf("invalid --base-url %q: host is required", raw)
	case u.User != nil || u.RawQuery != "" || u.Fragment != "":
		return "", fmt.Errorf("invalid --base-url %q: no credentials, query or fragment", raw)
	case u.Path != "" && u.Path != "/":
		return "", fmt.Errorf("invalid --base-url %q: a path prefix is not supported", raw)
	}
	return u.Scheme + "://" + u.Host, nil
}

// defaultBaseURL is the origin a local run is reached at: http on the
// listen port, with localhost standing in for an unspecified host.
func defaultBaseURL(listen string) (string, error) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "", fmt.Errorf("cannot derive a base URL from --listen %q: %w", listen, err)
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "localhost"
	}
	return "http://" + net.JoinHostPort(host, port), nil
}
