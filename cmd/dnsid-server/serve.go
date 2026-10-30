package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/urfave/cli/v3"

	"github.com/dnsid-ai/server/buildinfo"
	signermemory "github.com/dnsid-ai/server/components/signer/memory"
	"github.com/dnsid-ai/server/components/store/sqlite"
	"github.com/dnsid-ai/server/components/tlog/tessera"
	"github.com/dnsid-ai/server/config"
	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/registry/journal"
	"github.com/dnsid-ai/server/server"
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
// the memory signer, the memory journal and a log whose keys stay in
// memory and whose directory serve removes at exit, so nothing is written
// that survives exit, the anonymous authenticator, so a client needs no credential,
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
		Auth:       config.Plugin{Name: authenticatorAnonymous},
		Signer:     config.Plugin{Name: signerMemory},
		TLog:       config.Plugin{Name: defaultLog},
		ErrorCodes: config.DefaultErrorCodes,
	}
}

// startupTimeout bounds the start-up check of the configured zone against
// a DNS provider that can be remote.
const startupTimeout = 10 * time.Second

// shutdownTimeout bounds the whole shutdown, and requestGrace how long of
// it a request in flight has before its context is cancelled. Whatever is
// unfinished stays in the journal for the next start.
const (
	shutdownTimeout = 3 * time.Second
	requestGrace    = time.Second
)

// running is what serve has started, each part nil until it is.
type running struct {
	store          store
	journal        *journal.Journal
	log            *profileLog
	registry       *registry.Registry
	http           *http.Server
	cancelRequests context.CancelFunc
	// stopResumePending ends resumePendingLoop, and resumePendingDone is
	// closed once it has returned, so no pass is left using the registry.
	stopResumePending context.CancelFunc
	resumePendingDone chan struct{}
}

// shutdown stops what serve started, each part before the ones it feeds:
// the listener, the resume pass, the log writer, the log, the journal and
// the store, all within shutdownTimeout. It returns the HTTP server's
// error and logs the others.
func (r *running) shutdown() error {
	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	var err error
	if r.http != nil {
		grace, cancelGrace := context.WithTimeout(ctx, requestGrace)
		stop := context.AfterFunc(grace, r.cancelRequests)
		err = r.http.Shutdown(ctx)
		stop()
		cancelGrace()
		r.cancelRequests()
	}
	if r.stopResumePending != nil {
		r.stopResumePending()
		<-r.resumePendingDone
	}
	if r.registry != nil {
		if err := r.registry.Close(ctx); err != nil {
			log.Printf("stopping the log writer: %v", err)
		}
	}
	if r.log != nil {
		if err := r.log.Close(ctx); err != nil {
			log.Printf("closing the log: %v", err)
		}
	}
	if r.journal != nil {
		if err := r.journal.Close(); err != nil {
			log.Printf("closing the journal: %v", err)
		}
	}
	if r.store != nil {
		if err := r.store.Close(); err != nil {
			log.Printf("closing the store: %v", err)
		}
	}
	return err
}

// serve runs the server on file until ctx ends. local says file is the
// local profile, whose log lives in a temporary directory with its keys
// in memory, so nothing survives exit.
func serve(ctx context.Context, file *config.File, local bool) (err error) {
	var run running
	defer func() { err = errors.Join(err, run.shutdown()) }()

	// A block the file leaves out selects the part's default plugin. An
	// auth block has none: see openAuthenticator.
	file.Store.Name = cmp.Or(file.Store.Name, defaultStore)
	file.Signer.Name = cmp.Or(file.Signer.Name, defaultSigner)
	file.DNS.Name = cmp.Or(file.DNS.Name, defaultDNSProvider)
	file.TLog.Name = cmp.Or(file.TLog.Name, defaultLog)
	file.Events.Name = cmp.Or(file.Events.Name, defaultEvents)
	file.ResumeInterval = cmp.Or(file.ResumeInterval, config.DefaultResumeInterval)
	file.ErrorCodes = errorCodesPath(cmp.Or(file.ErrorCodes, config.DefaultErrorCodes), file.DataDir)
	codes, missing, err := server.LoadErrorCodes(file.ErrorCodes)
	if err != nil {
		return err
	}
	if len(missing) > 0 {
		log.Printf("WARNING: error_codes %s leaves out %s, which answer the default profile's error codes", file.ErrorCodes, strings.Join(missing, ", "))
	}
	st, err := openStore(file.Store, file.DataDir)
	if err != nil {
		return err
	}
	run.store = st
	auth, err := openAuthenticator(file.Auth)
	if err != nil {
		return err
	}
	signer, err := openProfileSigner(file, local)
	if err != nil {
		return err
	}
	dns, err := openDNS(file.DNS, file.Zone, file.DataDir)
	if err != nil {
		return err
	}
	events, err := openEvents(file.Events)
	if err != nil {
		return err
	}
	// The journal opens before the log: its exclusive lock is what stops
	// a second server on the same volume before it writes the log.
	// The local profile keeps its journal in memory, as its log is lost
	// at exit too.
	var pending registry.Journal
	if !local {
		j, err := journal.Open(filepath.Join(file.DataDir, journal.File))
		if err != nil {
			return err
		}
		run.journal, pending = j, j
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
	run.log = tl
	reg, err := registry.New(st, registry.Options{
		Zone:            file.Zone,
		Entity:          file.Entity,
		ExternalURL:     file.ExternalURL,
		Signer:          signer,
		DNSProvider:     dns,
		ZoneCacheTTL:    file.ZoneCacheTTL,
		TransparencyLog: tl,
		Journal:         pending,
		Events:          events,
	})
	if err != nil {
		return err
	}
	run.registry = reg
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

	// A log restored from before the store would let a finished entry
	// vanish from it, so the start stops here; nothing else runs before
	// the listener.
	checkCtx, cancel = context.WithTimeout(context.Background(), startupTimeout)
	err = reg.CheckLog(checkCtx)
	cancel()
	if err != nil {
		return err
	}

	log.Printf("dnsid-server %s listening on %s (zone=%s entity=%s external_url=%s store=%s auth=%s signer=%s dns=%s tlog=%s tlog_origin=%s tlog_scope=%s resume_interval=%s events=%s error_codes=%s)", buildinfo.Version, file.Listen, reg.Zone(), reg.Entity(), reg.ExternalURL(), file.Store.Name, cmp.Or(file.Auth.Name, "none"), file.Signer.Name, file.DNS.Name, file.TLog.Name, tl.Origin(), tl.Scope(), file.ResumeInterval, file.Events.Name, file.ErrorCodes)
	httpSrv := &http.Server{
		Addr:              file.Listen,
		Handler:           server.New(server.Deps{Authenticator: auth, Registry: reg, TransparencyLog: tl, ErrorCodes: codes}),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       time.Minute,
	}
	// A request's context is cancelled when its grace at shutdown ends,
	// not when the signal arrives.
	requests, cancelRequests := context.WithCancel(context.Background())
	httpSrv.BaseContext = func(net.Listener) context.Context { return requests }
	run.http, run.cancelRequests = httpSrv, cancelRequests
	serveErr := make(chan error, 1)
	go func() { serveErr <- httpSrv.ListenAndServe() }()
	// The pass runs beside the listener, so a stuck log never holds the
	// read routes.
	resumePendingCtx, stopResumePending := context.WithCancel(ctx)
	run.stopResumePending, run.resumePendingDone = stopResumePending, make(chan struct{})
	go func() {
		defer close(run.resumePendingDone)
		resumePendingLoop(resumePendingCtx, reg, file.ResumeInterval)
	}()
	select {
	case err := <-serveErr:
		return err
	case <-ctx.Done():
		return nil
	}
}

// errorCodesPath is the error_codes setting with a relative path resolved
// under the data directory; a built-in profile name is left as it is.
func errorCodesPath(setting, dataDir string) string {
	if setting == server.ErrorCodesDefault || setting == server.ErrorCodesLegacy || filepath.IsAbs(setting) {
		return setting
	}
	return filepath.Join(dataDir, setting)
}

// resumePendingLoop resumes the pending log entries at once and then every
// interval until ctx ends.
func resumePendingLoop(ctx context.Context, reg *registry.Registry, interval time.Duration) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		resumePass(ctx, reg)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// resumePass runs one pass and writes a warning line per entry it could
// not finish: the stuck-entry signal.
func resumePass(ctx context.Context, reg *registry.Registry) {
	left, err := reg.ResumePending(ctx)
	if errors.Is(err, registry.ErrResumeRunning) {
		return
	}
	if err != nil && ctx.Err() == nil {
		log.Printf("WARNING: resuming pending log entries: %v", err)
	}
	now := time.Now()
	for _, e := range left {
		log.Printf("WARNING: pending log entry fqdn=%s type=%s age=%s attempts=%d last_error=%q", e.FQDN, e.Type, now.Sub(e.MarkedAt).Truncate(time.Second), e.Attempts, e.LastError)
	}
}

// signerMemory names the local profile's signer in the start line. It is
// not in the signers table, so no file can select it.
const signerMemory = "memory"

// openProfileSigner opens the signer the file selects, or for the local
// profile a key generated in memory, with a warning that it is lost at
// exit.
func openProfileSigner(file *config.File, local bool) (registry.EntitySigner, error) {
	if !local || file.Signer.Name != signerMemory {
		return openSigner(file.Signer, file.DataDir)
	}
	s, err := signermemory.New()
	if err != nil {
		return nil, fmt.Errorf("signer: %w", err)
	}
	log.Printf("WARNING: signer is memory: the entity key is lost at exit, and no record it signed verifies after a restart")
	return s, nil
}

// openProfileLog opens the log the file selects, or for the local
// profile the tessera plugin on a temporary directory with both keys
// generated in memory, which the returned log removes when closed.
func openProfileLog(ctx context.Context, file *config.File, prefix string, local bool) (*profileLog, error) {
	if !local {
		l, err := openTLog(ctx, file.TLog, file.DataDir, prefix)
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
