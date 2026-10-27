package main

import (
	"cmp"
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/urfave/cli/v3"

	"github.com/dnsid-ai/server/buildinfo"
	"github.com/dnsid-ai/server/components/tlog/tessera"
	"github.com/dnsid-ai/server/config"
	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/server"
	"github.com/dnsid-ai/server/sqlite"
)

func serveCommand() *cli.Command {
	var (
		configPath string
		listen     string
	)
	return &cli.Command{
		Name:  "serve",
		Usage: "serve the registry API",
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:        "config",
				Usage:       "configuration file; without one the local profile runs",
				Sources:     cli.EnvVars("DNSID_CONFIG"),
				Destination: &configPath,
			},
			&cli.StringFlag{
				Name:        "listen",
				Usage:       "listen address, over the file's listen",
				DefaultText: config.DefaultListen,
				Sources:     cli.EnvVars("DNSID_LISTEN"),
				Destination: &listen,
			},
		},
		Action: func(ctx context.Context, cmd *cli.Command) error {
			file, err := loadConfig(configPath)
			if err != nil {
				return err
			}
			if cmd.IsSet("listen") {
				file.Listen = listen
			}
			return serve(ctx, file, configPath == "")
		},
	}
}

// loadConfig reads the file at path, or builds the local profile when
// there is none.
func loadConfig(path string) (*config.File, error) {
	if path == "" {
		return localProfile(), nil
	}
	return config.Load(path)
}

// localZone is the managed zone of the local profile. The test top-level
// domain is reserved for exactly this (RFC 6761): nothing under it
// resolves on the public Internet, so an agent registered on a laptop
// cannot be mistaken for a real one, and the design document's local
// environment names its agents directly under it.
const localZone = "test"

// localEntity is the entity of the local profile. It has two labels
// because dnsid-go refuses a record whose gi is a bare top-level domain,
// so the zone itself cannot be the entity here.
const localEntity = "registry." + localZone

// localProfile is what runs with no configuration file: the memory store,
// the memory signer and a log whose keys stay in memory and whose
// directory serve removes at exit, so nothing is written that survives
// exit, the anonymous authenticator, so a client needs no credential,
// and the test zone, so an agent can be registered without choosing one.
func localProfile() *config.File {
	return &config.File{
		Listen:      config.DefaultListen,
		DataDir:     config.DefaultDataDir,
		Zone:        localZone,
		Entity:      localEntity,
		ExternalURL: "https://" + localZone,
		Store: config.Plugin{
			Name:   "sqlite",
			Config: map[string]any{"path": sqlite.Memory},
		},
		Auth:   config.Plugin{Name: authenticatorAnonymous},
		Signer: config.Plugin{Name: signerMemory},
		TLog:   config.Plugin{Name: defaultLog},
	}
}

// startupTimeout bounds the start-up check of the configured zone against
// a DNS provider that can be remote.
const startupTimeout = 10 * time.Second

// shutdownTimeout bounds the HTTP server's and the log's shutdown.
const shutdownTimeout = 5 * time.Second

// serve runs the server on file until ctx ends. local says file is the
// local profile, whose log lives in a temporary directory with its keys
// in memory, so nothing survives exit.
func serve(ctx context.Context, file *config.File, local bool) error {
	// A block the file leaves out selects the part's default plugin. An
	// auth block has none: see openAuthenticator.
	file.Store.Name = cmp.Or(file.Store.Name, defaultStore)
	file.Signer.Name = cmp.Or(file.Signer.Name, defaultSigner)
	file.DNS.Name = cmp.Or(file.DNS.Name, defaultDNSProvider)
	file.TLog.Name = cmp.Or(file.TLog.Name, defaultLog)
	file.Events.Name = cmp.Or(file.Events.Name, defaultEvents)
	st, err := openStore(file)
	if err != nil {
		return err
	}
	defer st.Close()
	auth, err := openAuthenticator(file)
	if err != nil {
		return err
	}
	if file.Auth.Name == authenticatorAnonymous {
		log.Printf("WARNING: auth is anonymous: every request under /api/v1 is accepted without a credential")
	}
	signer, err := openSigner(file)
	if err != nil {
		return err
	}
	dns, err := openDNS(file)
	if err != nil {
		return err
	}
	if file.DNS.Name == dnsProviderMemory {
		log.Printf("WARNING: dns is memory: records are published nowhere a resolver can see")
	}
	events, err := openEvents(file)
	if err != nil {
		return err
	}
	// The log's prefix is the external URL as the records carry it, so
	// it is derived the way the registry derives it.
	externalURL, err := registry.ExternalOrigin(file.Zone, file.ExternalURL)
	if err != nil {
		return fmt.Errorf("external URL: %w", err)
	}
	tl, err := openProfileLog(ctx, file, externalURL+registry.LogPath, local)
	if err != nil {
		return err
	}
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := tl.Close(closeCtx); err != nil {
			log.Printf("closing the log: %v", err)
		}
	}()
	reg, err := registry.New(st, registry.Options{Zone: file.Zone, Entity: file.Entity, ExternalURL: file.ExternalURL, Signer: signer, DNSProvider: dns, ZoneCacheTTL: file.ZoneCacheTTL, TransparencyLog: tl, Events: events})
	if err != nil {
		return err
	}
	// Assigned names go under the configured zone, so the provider must
	// hold it; registry.New takes no context, so the check is here.
	checkCtx, cancel := context.WithTimeout(context.Background(), startupTimeout)
	held, err := dns.HasZone(checkCtx, reg.Zone())
	cancel()
	if err != nil {
		return fmt.Errorf("dns: checking zone %s: %w", reg.Zone(), err)
	}
	if !held {
		return fmt.Errorf("dns: zone %s is not held by the %q provider", reg.Zone(), file.DNS.Name)
	}

	log.Printf("dnsid-server %s listening on %s (zone=%s entity=%s external_url=%s store=%s auth=%s signer=%s dns=%s tlog=%s tlog_origin=%s tlog_scope=%s events=%s)", buildinfo.Version, file.Listen, reg.Zone(), reg.Entity(), reg.ExternalURL(), file.Store.Name, cmp.Or(file.Auth.Name, "none"), file.Signer.Name, file.DNS.Name, file.TLog.Name, tl.Origin(), tl.Scope(), file.Events.Name)
	httpSrv := &http.Server{
		Addr:              file.Listen,
		Handler:           server.New(server.Deps{Authenticator: auth, Registry: reg, TransparencyLog: tl}),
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
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		return httpSrv.Shutdown(shutdownCtx)
	}
}

// openProfileLog opens the log the file selects, or for the local
// profile the tessera plugin on a temporary directory with both keys
// generated in memory, which the returned log removes when closed.
func openProfileLog(ctx context.Context, file *config.File, prefix string, local bool) (*profileLog, error) {
	if !local {
		l, err := openTLog(ctx, file, prefix)
		if err != nil {
			return nil, err
		}
		return &profileLog{openedLog: l}, nil
	}
	dir, err := os.MkdirTemp("", "dnsid-log-")
	if err != nil {
		return nil, fmt.Errorf("tlog: %w", err)
	}
	var c tessera.Config
	if err := file.TLog.Decode(&c); err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("tlog: %w", err)
	}
	l, err := tessera.Open(ctx, tessera.Options{Dir: dir, Prefix: prefix, Scope: c.Scope})
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("tlog: %w", err)
	}
	log.Printf("the log is in %s and is removed at exit", dir)
	return &profileLog{openedLog: l, tempDir: dir}, nil
}

// profileLog is the open log plus the temporary directory the local
// profile keeps it in, empty for a file profile.
type profileLog struct {
	openedLog
	tempDir string
}

// Close closes the log and removes the local profile's directory.
func (l *profileLog) Close(ctx context.Context) error {
	err := l.openedLog.Close(ctx)
	if l.tempDir != "" {
		if rmErr := os.RemoveAll(l.tempDir); err == nil {
			err = rmErr
		}
	}
	return err
}
