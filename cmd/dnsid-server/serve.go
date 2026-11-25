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

package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/urfave/cli/v3"

	"github.com/dnsid-ai/server/buildinfo"
	"github.com/dnsid-ai/server/components"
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

// shutdownTimeout bounds each of the HTTP server's and the log's shutdown;
// it is at least one resume timeout.
const shutdownTimeout = max(3*time.Second, registry.ResumeTimeout)

// running is what serve has started, each part nil until it is.
type running struct {
	logger  *slog.Logger
	store   store
	journal *journal.Journal
	tlog    *profileLog
	http    *http.Server
	// stopResumePending ends the registry's Run, and resumePendingDone is
	// closed once it has returned, so the resume pending process no longer
	// uses the registry.
	stopResumePending context.CancelFunc
	resumePendingDone chan struct{}
}

// shutdown stops what serve started, each part before the ones it feeds:
// the listener, the resume pending process, the log, the journal and the
// store. It returns the HTTP server's error and logs the others.
func (r *running) shutdown() error {
	var err error
	if r.http != nil {
		ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		err = r.http.Shutdown(ctx)
		cancel()
	}
	if r.stopResumePending != nil {
		r.stopResumePending()
		<-r.resumePendingDone
	}
	if r.tlog != nil {
		ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		if err := r.tlog.Close(ctx); err != nil {
			r.logger.Error("closing the log", "error", err)
		}
		cancel()
	}
	if r.journal != nil {
		if err := r.journal.Close(); err != nil {
			r.logger.Error("closing the journal", "error", err)
		}
	}
	if r.store != nil {
		if err := r.store.Close(); err != nil {
			r.logger.Error("closing the store", "error", err)
		}
	}
	return err
}

// logOutput is where serve writes its log.
var logOutput io.Writer = os.Stderr

// newLogger returns a logger writing format to w, or an error naming the
// field for a format that is not json or text.
func newLogger(format string, w io.Writer) (*slog.Logger, error) {
	switch format {
	case config.LogFormatJSON:
		return slog.New(slog.NewJSONHandler(w, nil)), nil
	case config.LogFormatText:
		return slog.New(slog.NewTextHandler(w, nil)), nil
	}
	return nil, fmt.Errorf("log_format %q is not %s or %s", format, config.LogFormatJSON, config.LogFormatText)
}

// serve runs the server on file until ctx ends. local says file is the
// local profile, whose log lives in a temporary directory with its keys
// in memory, so nothing survives exit.
func serve(ctx context.Context, file *config.File, local bool) (err error) {
	file.LogFormat = cmp.Or(file.LogFormat, config.LogFormatJSON)
	logger, err := newLogger(file.LogFormat, logOutput)
	if err != nil {
		return err
	}
	// As the default it also carries the standard log package's lines.
	slog.SetDefault(logger)
	run := running{logger: logger}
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
		logger.Warn(fmt.Sprintf("error_codes %s leaves out %s, which answer the default profile's error codes", file.ErrorCodes, strings.Join(missing, ", ")))
	}
	st, err := openStore(file.Store, file.DataDir)
	if err != nil {
		return err
	}
	run.store = st
	auth, err := openAuthenticator(file.Auth, file.DataDir)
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
	run.tlog = tl
	if tl.tempDir != "" {
		logger.Info("the log is in " + tl.tempDir + " and is removed at exit")
	}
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
	// Each part gets the logger and gives its metrics through the optional
	// hooks in components.
	parts := []any{st, signer, dns, tl.openedLog, events, auth, pending, reg}
	metrics := prometheus.NewRegistry()
	metrics.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	// The server registers its request metrics first, so a part that
	// repeats one of their names fails the start below rather than New.
	handler := server.New(server.Deps{Authenticator: auth, Registry: reg, TransparencyLog: tl, ErrorCodes: codes, Logger: logger, Metrics: metrics, MaxRequestBytes: file.MaxRequestBytes})
	for _, c := range parts {
		if c, ok := c.(components.LoggerApplier); ok {
			c.ApplyLogger(logger)
		}
		if c, ok := c.(components.MetricsProvider); ok {
			for _, collector := range c.ProvideMetrics() {
				if err := metrics.Register(collector); err != nil {
					return fmt.Errorf("metrics: %w", err)
				}
			}
		}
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

	// A log restored from before the store would let a finished entry
	// vanish from it, so the start stops here; nothing else runs before
	// the listener.
	checkCtx, cancel = context.WithTimeout(context.Background(), startupTimeout)
	err = reg.CheckLog(checkCtx)
	cancel()
	if err != nil {
		return err
	}

	logger.Info("dnsid-server "+buildinfo.Version+" listening on "+file.Listen, "log_format", file.LogFormat, "zone", reg.Zone(), "entity", reg.Entity(), "external_url", reg.ExternalURL(), "store", file.Store.Name, "auth", cmp.Or(file.Auth.Name, "none"), "signer", file.Signer.Name, "dns", file.DNS.Name, "tlog", file.TLog.Name, "tlog_origin", tl.Origin(), "tlog_scope", tl.Scope(), "resume_interval", file.ResumeInterval, "events", file.Events.Name, "error_codes", file.ErrorCodes)
	httpSrv := &http.Server{
		Addr:              file.Listen,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       time.Minute,
	}
	run.http = httpSrv
	serveErr := make(chan error, 1)
	go func() { serveErr <- httpSrv.ListenAndServe() }()
	// The resume pending process runs beside the listener, so a stuck log
	// never holds the read routes.
	resumePendingCtx, stopResumePending := context.WithCancel(ctx)
	run.stopResumePending, run.resumePendingDone = stopResumePending, make(chan struct{})
	go func() {
		defer close(run.resumePendingDone)
		reg.Run(resumePendingCtx, file.ResumeInterval)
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

// signerMemory names the local profile's signer in the start line. It is
// not in the signers table, so no file can select it.
const signerMemory = "memory"

// openProfileSigner opens the signer the file selects, or for the local
// profile a key generated in memory, which is lost at exit.
func openProfileSigner(file *config.File, local bool) (registry.EntitySigner, error) {
	if !local || file.Signer.Name != signerMemory {
		return openSigner(file.Signer, file.DataDir)
	}
	s, err := signermemory.New()
	if err != nil {
		return nil, fmt.Errorf("signer: %w", err)
	}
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
