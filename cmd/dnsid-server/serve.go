package main

import (
	"cmp"
	"context"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/urfave/cli/v3"

	"github.com/dnsid-ai/server/buildinfo"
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
			return serve(ctx, file)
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

// localIngress is where the local profile's agent names resolve to: the
// machine the server runs on.
const localIngress = "127.0.0.1"

// localProfile is what runs with no configuration file: the memory store
// and the memory signer, so nothing is written and nothing survives
// exit, the anonymous authenticator, so a client needs no credential,
// and the test zone, so an agent can be registered without choosing one.
func localProfile() *config.File {
	return &config.File{
		Listen:  config.DefaultListen,
		DataDir: config.DefaultDataDir,
		Zone:    localZone,
		Entity:  localEntity,
		BaseURL: "https://" + localZone,
		Ingress: localIngress,
		Store: config.Plugin{
			Name:   "sqlite",
			Config: map[string]any{"path": sqlite.Memory},
		},
		Auth:   config.Plugin{Name: authenticatorAnonymous},
		Signer: config.Plugin{Name: signerMemory},
	}
}

// startupTimeout bounds the start-up check of the configured zone against
// a DNS provider that can be remote.
const startupTimeout = 10 * time.Second

func serve(ctx context.Context, file *config.File) error {
	// A block the file leaves out selects the part's default plugin. An
	// auth block has none: see openAuthenticator.
	file.Store.Name = cmp.Or(file.Store.Name, defaultStore)
	file.Signer.Name = cmp.Or(file.Signer.Name, defaultSigner)
	file.DNS.Name = cmp.Or(file.DNS.Name, defaultDNSProvider)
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
	reg, err := registry.New(st, registry.Options{Zone: file.Zone, Entity: file.Entity, BaseURL: file.BaseURL, Signer: signer, DNSProvider: dns, Ingress: file.Ingress, ZoneCacheTTL: file.ZoneCacheTTL})
	if err != nil {
		return err
	}
	if reg.Ingress() == "" {
		log.Printf("no ingress is configured: agents get a _dnsid record and no address record, so their names resolve only if the operator serves them otherwise")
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

	log.Printf("dnsid-server %s listening on %s (zone=%s entity=%s base_url=%s ingress=%s store=%s auth=%s signer=%s dns=%s)", buildinfo.Version, file.Listen, reg.Zone(), reg.Entity(), reg.BaseURL(), cmp.Or(reg.Ingress(), "none"), file.Store.Name, cmp.Or(file.Auth.Name, "none"), file.Signer.Name, file.DNS.Name)
	httpSrv := &http.Server{
		Addr:              file.Listen,
		Handler:           server.New(server.Deps{Authenticator: auth, Registry: reg}),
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
