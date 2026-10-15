package main

import (
	"cmp"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/urfave/cli/v3"

	"github.com/dnsid-ai/server/buildinfo"
	"github.com/dnsid-ai/server/dnsprovider/coredns"
	"github.com/dnsid-ai/server/dnsprovider/namecom"
	"github.com/dnsid-ai/server/dnsprovider/route53"
	"github.com/dnsid-ai/server/dnsserver"
	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/server"
	"github.com/dnsid-ai/server/sqlite"
	"github.com/dnsid-ai/server/tlog"
)

// Store profiles. The local profile is in-memory and forgets everything
// on restart; the self-hosted profile is SQLite on the data volume.
const (
	storeMemory = "memory"
	storeSQLite = "sqlite"
)

// registryDBFile is the SQLite store's database under the data directory.
// SQLite keeps "-wal" and "-shm" files beside it while the server runs.
const registryDBFile = "registry.db"

// DNS providers. The memory provider holds records for the local
// nameserver; the CoreDNS provider writes a zone file for a CoreDNS file
// plugin to serve; Route 53 and Name.com publish into a hosted zone
// through their APIs.
const (
	dnsProviderMemory  = "memory"
	dnsProviderCoreDNS = "coredns"
	dnsProviderRoute53 = "route53"
	dnsProviderNamecom = "namecom"
)

// corednsDir is where the CoreDNS zone file lives under the data directory
// unless --coredns-zone-file says otherwise.
const corednsDir = "coredns"

// defaultListen binds every interface because the container does not
// terminate TLS and sits behind the operator's ingress or the local harness.
const defaultListen = ":8080"

// defaultDataDir is the one persistent volume: store, log and key material.
const defaultDataDir = "/data"

// Where the long-lived keys live under the data directory: the OIDC
// issuer's RSA key and the Ed25519 entity key that signs every record.
// The log key lives beside the log instead.
const (
	issuerKeyFile = "keys/oidc-issuer.pem"
	entityKeyFile = "keys/entity.pem"
)

// logDir is where the transparency log lives under the data directory:
// the log key and tessera's storage, as tlog lays them out.
const logDir = "tlog"

// defaultTokenLifetime is how long an OIDC token the issuer mints is
// valid unless --token-lifetime says otherwise: short, as the SDKs advise.
const defaultTokenLifetime = 15 * time.Minute

// defaultLogScope is the DNSid log scope a server runs with unless told
// otherwise: testnet, which verifiers accept without a witness quorum. An
// empty serveConfig.logScope means this, so a config built without the
// flag still opens a log.
const defaultLogScope = "testnet"

type serveConfig struct {
	listen                 string
	store                  string
	dataDir                string
	baseURL                string
	tokenLifetime          time.Duration
	logPrefix              string
	logScope               string
	allowInsecureAnonymous bool
	allowSelfManaged       bool
	agentCAFile            string
	selfManagedResolve     []string
	bootstrapAdminKey      string
	hostedPort             string
	dnsListen              string
	zone                   string
	entity                 string
	dnsProvider            string
	corednsZoneFile        string
	corednsNameservers     []string
	route53HostedZoneID    string
	namecomUsername        string
	namecomToken           string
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
			&cli.DurationFlag{
				Name:        "token-lifetime",
				Usage:       "how long a token the OIDC issuer mints is valid",
				Value:       defaultTokenLifetime,
				Sources:     cli.EnvVars("DNSID_TOKEN_LIFETIME"),
				Destination: &cfg.tokenLifetime,
			},
			&cli.StringFlag{
				Name:        "log-prefix",
				Usage:       "URL the transparency log is published at; its host and path are the checkpoint origin (default: <base-url>/log)",
				Sources:     cli.EnvVars("DNSID_LOG_PREFIX"),
				Destination: &cfg.logPrefix,
			},
			&cli.StringFlag{
				Name:        "log-scope",
				Usage:       "DNSid log scope written into lr references: public, testnet or private-<name>",
				Value:       defaultLogScope,
				Sources:     cli.EnvVars("DNSID_LOG_SCOPE"),
				Destination: &cfg.logScope,
			},
			&cli.StringFlag{
				Name:        "zone",
				Usage:       "the managed zone agents are registered under, such as agents.example.com; required",
				Sources:     cli.EnvVars("DNSID_ZONE"),
				Destination: &cfg.zone,
			},
			&cli.StringFlag{
				Name:        "entity",
				Usage:       "the accountable entity behind every agent, the gi tag of their records (default: the zone)",
				Sources:     cli.EnvVars("DNSID_ENTITY"),
				Destination: &cfg.entity,
			},
			&cli.BoolFlag{
				Name:        "allow-insecure-anonymous",
				Usage:       "treat every API request without an API key as an admin; local profile only",
				Sources:     cli.EnvVars("DNSID_ALLOW_INSECURE_ANONYMOUS"),
				Destination: &cfg.allowInsecureAnonymous,
			},
			&cli.BoolFlag{
				Name:        "allow-self-managed",
				Usage:       "register agents on their own names that host their own operational key, which the registry verifies by fetching it; off by default",
				Sources:     cli.EnvVars("DNSID_ALLOW_SELF_MANAGED"),
				Destination: &cfg.allowSelfManaged,
			},
			&cli.StringFlag{
				Name:        "agent-ca-file",
				Usage:       "PEM file of CA certificates trusted, besides the system roots, for the HTTPS hosts of self-managed agents; for agents under a private CA",
				Sources:     cli.EnvVars("DNSID_AGENT_CA_FILE"),
				Destination: &cfg.agentCAFile,
			},
			&cli.StringSliceFlag{
				Name:        "self-managed-resolve",
				Usage:       "name=host:port, repeatable: dial the address for a self-managed agent at or below the name instead of resolving it; for a test that hosts an agent on a loopback port, never for a deployment",
				Sources:     cli.EnvVars("DNSID_SELF_MANAGED_RESOLVE"),
				Destination: &cfg.selfManagedResolve,
			},
			&cli.StringFlag{
				Name:        "bootstrap-admin-key",
				Usage:       "an admin API key to install at start, at least 16 characters (default: one is generated and printed when the store has no keys)",
				Sources:     cli.EnvVars("DNSID_BOOTSTRAP_ADMIN_KEY"),
				Destination: &cfg.bootstrapAdminKey,
			},
			&cli.StringFlag{
				Name:        "hosted-port",
				Usage:       "port of the ku and ek URLs on the agents' and the entity's own names, when the TLS front for those names listens on one other than the scheme's; none when empty",
				Sources:     cli.EnvVars("DNSID_HOSTED_PORT"),
				Destination: &cfg.hostedPort,
			},
			&cli.StringFlag{
				Name:        "dns-listen",
				Usage:       "address of the local nameserver that serves the memory provider's _dnsid records, which are forgotten on restart; off when empty",
				Sources:     cli.EnvVars("DNSID_DNS_LISTEN"),
				Destination: &cfg.dnsListen,
			},
			&cli.StringFlag{
				Name:        "dns-provider",
				Usage:       "where _dnsid records are published: memory (local nameserver), coredns (zone file), route53 or namecom",
				Value:       dnsProviderMemory,
				Sources:     cli.EnvVars("DNSID_DNS_PROVIDER"),
				Destination: &cfg.dnsProvider,
			},
			&cli.StringFlag{
				Name:        "coredns-zone-file",
				Usage:       "zone file the coredns provider writes (default: <data>/" + corednsDir + "/<zone>.zone)",
				Sources:     cli.EnvVars("DNSID_COREDNS_ZONE_FILE"),
				Destination: &cfg.corednsZoneFile,
			},
			&cli.StringSliceFlag{
				Name:        "coredns-nameserver",
				Usage:       "NS record of the zone in the written file, repeatable; the first is the SOA primary (default: ns1.<zone>)",
				Sources:     cli.EnvVars("DNSID_COREDNS_NAMESERVER"),
				Destination: &cfg.corednsNameservers,
			},
			&cli.StringFlag{
				Name:        "route53-hosted-zone-id",
				Usage:       "Route 53 hosted zone of the managed zone; credentials and region come from the AWS environment",
				Sources:     cli.EnvVars("DNSID_ROUTE53_HOSTED_ZONE_ID"),
				Destination: &cfg.route53HostedZoneID,
			},
			&cli.StringFlag{
				Name:        "namecom-username",
				Usage:       "Name.com API username; the managed zone is the domain",
				Sources:     cli.EnvVars("DNSID_NAMECOM_USERNAME"),
				Destination: &cfg.namecomUsername,
			},
			&cli.StringFlag{
				Name:        "namecom-token",
				Usage:       "Name.com API token",
				Sources:     cli.EnvVars("DNSID_NAMECOM_TOKEN"),
				Destination: &cfg.namecomToken,
			},
		},
		Action: func(ctx context.Context, _ *cli.Command) error {
			return serve(ctx, cfg)
		},
	}
}

// deps picks the concrete dependencies the flags select that need no
// store or listener: the zone, the entity, the hosted port, the token
// lifetime, the self-managed switch and the key fetcher for self-managed
// agents. serve adds the store, the authenticator over it, the base URL,
// the issuer key and the log it resolved and hands the result to
// server.New. The zone, the entity, the hosted port, the CA file and the
// resolve entries are validated here so a misspelt flag fails at start.
func deps(cfg serveConfig) (server.Deps, error) {
	d := server.Deps{AllowSelfManaged: cfg.allowSelfManaged}
	if cfg.zone == "" {
		return d, errors.New("--zone is required: the managed zone agents are registered under")
	}
	if cfg.tokenLifetime < 0 {
		return d, fmt.Errorf("invalid --token-lifetime %s: must be positive", cfg.tokenLifetime)
	}
	d.TokenLifetime = cfg.tokenLifetime
	zone, err := registry.NormalizeFQDN(cfg.zone)
	if err != nil {
		return d, fmt.Errorf("invalid --zone %q: %w", cfg.zone, err)
	}
	d.Zone, d.Entity = zone, zone
	if cfg.entity != "" {
		if d.Entity, err = registry.NormalizeFQDN(cfg.entity); err != nil {
			return d, fmt.Errorf("invalid --entity %q: %w", cfg.entity, err)
		}
	}
	if d.KeyFetcher, err = keyFetcher(cfg); err != nil {
		return d, err
	}
	if cfg.hostedPort != "" {
		port, err := strconv.Atoi(cfg.hostedPort)
		if err != nil || port < 1 || port > 65535 {
			return d, fmt.Errorf("invalid --hosted-port %q: want a port number", cfg.hostedPort)
		}
		d.HostedPort = cfg.hostedPort
	}
	return d, nil
}

// keyFetcher is the registry.KeyFetcher the flags select for self-managed
// agents: HTTPS on the system roots plus the CAs in --agent-ca-file, with
// --self-managed-resolve's name=host:port entries as the dial overrides.
// Nil when neither flag is set, which is the registry's own default.
func keyFetcher(cfg serveConfig) (registry.KeyFetcher, error) {
	if cfg.agentCAFile == "" && len(cfg.selfManagedResolve) == 0 {
		return nil, nil
	}
	f := &registry.HTTPSKeyFetcher{}
	if cfg.agentCAFile != "" {
		pem, err := os.ReadFile(cfg.agentCAFile)
		if err != nil {
			return nil, fmt.Errorf("reading --agent-ca-file: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("--agent-ca-file %s holds no CA certificate", cfg.agentCAFile)
		}
		f.RootCAs = pool
	}
	for _, entry := range cfg.selfManagedResolve {
		name, addr, ok := strings.Cut(entry, "=")
		if !ok || name == "" || addr == "" {
			return nil, fmt.Errorf("invalid --self-managed-resolve %q: want name=host:port", entry)
		}
		if name, err := registry.NormalizeFQDN(name); err != nil {
			return nil, fmt.Errorf("invalid --self-managed-resolve %q: %w", entry, err)
		} else if _, _, err := net.SplitHostPort(addr); err != nil {
			return nil, fmt.Errorf("invalid --self-managed-resolve %q: %w", entry, err)
		} else {
			if f.Resolve == nil {
				f.Resolve = map[string]string{}
			}
			f.Resolve[name] = addr
		}
	}
	return f, nil
}

// authenticator is the Authenticator the flags select over the store the
// keys live in. API keys always authenticate; --allow-insecure-anonymous
// adds the anonymous admin behind them, so a request with no key, or an
// unknown one, is still let in on the local profile.
func authenticator(cfg serveConfig, store registry.Store) server.Authenticator {
	keys := server.APIKeys{Store: store}
	if !cfg.allowInsecureAnonymous {
		return keys
	}
	log.Printf("warning: --allow-insecure-anonymous is set, every API request without an API key is treated as an admin")
	return server.Chain{keys, server.Anonymous{}}
}

// openStore opens the store the --store flag selects and returns it with
// the function that closes it. The memory store needs nothing and closing
// it does nothing. The SQLite store is registry.db under the data
// directory, created with its schema on first start; it must be closed
// once no request can reach it, so the write-ahead log is folded into the
// file. An unknown profile is refused before anything touches the disk.
func openStore(cfg serveConfig) (registry.Store, func() error, error) {
	switch cfg.store {
	case storeMemory:
		return &registry.MemoryStore{}, func() error { return nil }, nil
	case storeSQLite:
		path := filepath.Join(cfg.dataDir, registryDBFile)
		st, err := sqlite.Open(path)
		if err != nil {
			return nil, nil, fmt.Errorf("opening the SQLite store at %s: %w", path, err)
		}
		return st, st.Close, nil
	default:
		return nil, nil, fmt.Errorf("unknown --store %q (want %s or %s)", cfg.store, storeMemory, storeSQLite)
	}
}

// serve runs the HTTP server, and the local nameserver when asked for
// one, until ctx is cancelled or a listener fails. The store and the
// transparency log are open for as long as the server runs. The flags
// that can be checked without the disk are checked before the data
// directory is touched.
func serve(ctx context.Context, cfg serveConfig) (err error) {
	if cfg.dnsListen != "" && cmp.Or(cfg.dnsProvider, dnsProviderMemory) != dnsProviderMemory {
		return fmt.Errorf("--dns-listen serves the memory provider's records; it needs --dns-provider=%s", dnsProviderMemory)
	}
	d, err := deps(cfg)
	if err != nil {
		return err
	}
	baseURL, err := resolveBaseURL(cfg.baseURL, cfg.listen)
	if err != nil {
		return err
	}
	logPrefix, origin, err := resolveLogPrefix(cfg.logPrefix, baseURL)
	if err != nil {
		return err
	}
	// The store is opened first and closed last, after the log, so no
	// handler can still be writing to it when it is closed.
	store, closeStore, err := openStore(cfg)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, closeStore()) }()
	d.Store = store
	d.Authenticator = authenticator(cfg, store)
	// The store always has an admin key to start from. A generated one is
	// printed here and nowhere else; with the memory store that is every
	// start, since the store forgets it. The write is quick and local and
	// must not be left half-done by a shutdown signal, so it ignores
	// cancellation.
	generated, err := server.EnsureBootstrapKey(context.WithoutCancel(ctx), store, cfg.bootstrapAdminKey)
	if err != nil {
		return err
	}
	if generated != "" {
		log.Printf("bootstrap admin key (shown once, store it now): %s", generated)
	}
	issuerKey, err := loadOrCreateRSAKey(filepath.Join(cfg.dataDir, issuerKeyFile))
	if err != nil {
		return fmt.Errorf("loading the OIDC issuer key: %w", err)
	}
	entityKey, err := loadOrCreateEd25519Key(filepath.Join(cfg.dataDir, entityKeyFile))
	if err != nil {
		return fmt.Errorf("loading the entity key: %w", err)
	}
	// The log is opened before the listener so a server that cannot serve
	// its checkpoint never answers at all, and closed after the listener
	// so the last checkpoint is published once no request can append.
	logScope := cmp.Or(cfg.logScope, defaultLogScope)
	lg, err := tlog.Open(ctx, tlog.Config{Dir: filepath.Join(cfg.dataDir, logDir), Origin: origin, Scope: logScope})
	if err != nil {
		return fmt.Errorf("opening the transparency log: %w", err)
	}
	defer func() { err = errors.Join(err, lg.Close()) }()

	d.BaseURL = baseURL
	d.IssuerKey = issuerKey
	d.EntityKey = entityKey
	d.Log = lg
	d.LogWriter = lg
	d.LogPrefix = logPrefix

	// The registry publishes into the provider on every transition. The
	// CoreDNS provider writes its zone file on open, so the nameserver has
	// a zone to load from the first start.
	provider, err := openDNSProvider(ctx, cfg, d.Zone)
	if err != nil {
		return err
	}
	d.DNSProvider = provider
	if _, ok := provider.(*registry.MemoryDNSProvider); ok {
		// The memory provider starts empty, so every live agent the store
		// remembers is published again before anything can ask for it. A
		// record that cannot be built is logged, as a failed publish on a
		// transition is, and the server serves.
		if err := server.PublishAll(ctx, d); err != nil {
			log.Printf("warning: republishing the stored agents' records at start: %v", err)
		}
	}
	closeNameserver := func() error { return nil }
	if cfg.dnsListen != "" {
		memory, ok := provider.(*registry.MemoryDNSProvider)
		if !ok {
			return fmt.Errorf("--dns-listen serves the memory provider's records; it needs --dns-provider=%s", dnsProviderMemory)
		}
		ns, err := dnsserver.Listen(ctx, dnsserver.Config{Addr: cfg.dnsListen, Records: memory})
		if err != nil {
			return err
		}
		closeNameserver = ns.Close
		log.Printf("dnsid-server nameserver listening on %s", ns.Addr())
	}

	log.Printf("dnsid-server %s listening on %s (store=%s dns-provider=%s base-url=%s zone=%s entity=%s token-lifetime=%s log-prefix=%s log-scope=%s self-managed=%v)", buildinfo.Version, cfg.listen, cfg.store, cmp.Or(cfg.dnsProvider, dnsProviderMemory), baseURL, d.Zone, d.Entity, cmp.Or(cfg.tokenLifetime, defaultTokenLifetime), logPrefix, logScope, cfg.allowSelfManaged)
	if len(cfg.selfManagedResolve) > 0 {
		log.Printf("warning: --self-managed-resolve is set, self-managed agents under %v are dialled at fixed addresses; this is for tests", cfg.selfManagedResolve)
	}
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

// openDNSProvider is the DNSProvider the flags select, for the managed
// zone deps validated. The memory provider needs nothing; the CoreDNS
// provider writes its zone file under the data directory unless told
// where else; Route 53 needs the hosted zone and takes its client from
// the AWS environment inside its own package, so the SDK stays there;
// Name.com needs the credentials and publishes into the managed zone as
// the domain. A hosted provider is not reached here: a bad credential
// surfaces on the first publish.
func openDNSProvider(ctx context.Context, cfg serveConfig, zone string) (registry.DNSProvider, error) {
	switch cmp.Or(cfg.dnsProvider, dnsProviderMemory) {
	case dnsProviderMemory:
		return &registry.MemoryDNSProvider{}, nil
	case dnsProviderCoreDNS:
		path := cmp.Or(cfg.corednsZoneFile, filepath.Join(cfg.dataDir, corednsDir, zone+".zone"))
		p, err := coredns.Open(coredns.Config{ZoneFile: path, Zone: zone, Nameservers: cfg.corednsNameservers})
		if err != nil {
			return nil, fmt.Errorf("opening the CoreDNS zone file: %w", err)
		}
		log.Printf("dnsid-server publishing _dnsid records for %s into %s", zone, path)
		return p, nil
	case dnsProviderRoute53:
		if cfg.route53HostedZoneID == "" {
			return nil, fmt.Errorf("--dns-provider=%s needs --route53-hosted-zone-id", dnsProviderRoute53)
		}
		p, err := route53.NewFromEnvironment(ctx, cfg.route53HostedZoneID)
		if err != nil {
			return nil, fmt.Errorf("opening the Route 53 provider: %w", err)
		}
		log.Printf("dnsid-server publishing _dnsid records for %s into Route 53 hosted zone %s", zone, cfg.route53HostedZoneID)
		return p, nil
	case dnsProviderNamecom:
		if cfg.namecomUsername == "" || cfg.namecomToken == "" {
			return nil, fmt.Errorf("--dns-provider=%s needs --namecom-username and --namecom-token", dnsProviderNamecom)
		}
		log.Printf("dnsid-server publishing _dnsid records for %s into Name.com domain %s", zone, zone)
		return &namecom.Provider{Username: cfg.namecomUsername, Token: cfg.namecomToken, Domain: zone}, nil
	default:
		return nil, fmt.Errorf("unknown --dns-provider %q (want %s, %s, %s or %s)", cfg.dnsProvider, dnsProviderMemory, dnsProviderCoreDNS, dnsProviderRoute53, dnsProviderNamecom)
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

// resolveLogPrefix validates the operator's --log-prefix, or derives
// <base-url>/log when none was given, and returns it with the checkpoint
// origin a verifier derives from it. The prefix is what a record's lr tag
// will name (step 7.3) and what the read surface is mounted under.
func resolveLogPrefix(raw, baseURL string) (prefix, origin string, err error) {
	if raw == "" {
		raw = baseURL + "/log"
	}
	origin, err = tlog.OriginFromLogPrefix(raw)
	if err != nil {
		return "", "", fmt.Errorf("invalid --log-prefix: %w", err)
	}
	return raw, origin, nil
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
