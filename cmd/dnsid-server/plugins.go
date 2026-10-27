package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/dnsid-ai/server/components/tlog/tessera"
	"github.com/dnsid-ai/server/config"
	"github.com/dnsid-ai/server/dnsprovider/zonefile"
	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/server"
	"github.com/dnsid-ai/server/sqlite"
)

// One table per replaceable part, from the plugin name in the
// configuration file to the constructor that decodes the block and opens
// the plugin. main is the only package that knows every plugin, so the
// tables live here and no plugin registers itself from init. A program
// that imports the module builds its own table with its own entries and
// uses the same loader.

// store is what a store constructor returns: the registry's Store plus
// Close, so serve can release it on shutdown. Close is required here and
// not on registry.Store because the registry never owns the store's
// lifecycle and a transaction handle must not carry a Close. A plugin
// with nothing to release returns nil from a one-line Close.
type store interface {
	registry.Store
	io.Closer
}

// storeConstructor opens the store a plugin block selects. dataDir is
// the data directory, for a plugin whose default location is under it.
type storeConstructor func(plugin config.Plugin, dataDir string) (store, error)

// defaultStore is selected when a file has no store block.
const defaultStore = "sqlite"

// sqliteFile is the database file under the data directory when the
// sqlite block names no path.
const sqliteFile = "registry.db"

var stores = map[string]storeConstructor{
	"sqlite": openSQLite,
}

func openSQLite(plugin config.Plugin, dataDir string) (store, error) {
	var c sqlite.Config
	if err := plugin.Decode(&c); err != nil {
		return nil, err
	}
	return sqlite.Open(cmp.Or(c.Path, filepath.Join(dataDir, sqliteFile)))
}

// openStore opens the store the file selects; serve has filled in the
// default name.
func openStore(file *config.File) (store, error) {
	open, err := pick("store", file.Store.Name, stores)
	if err != nil {
		return nil, err
	}
	s, err := open(file.Store, file.DataDir)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	return s, nil
}

// authenticatorConstructor builds the authenticator an auth block
// selects. Nothing here needs closing, so unlike a store the table
// returns the interface alone.
type authenticatorConstructor func(plugin config.Plugin) (server.Authenticator, error)

// authenticatorAnonymous is the name of the one authenticator plugin.
// serve warns at start when it is selected.
const authenticatorAnonymous = "anonymous"

var authenticators = map[string]authenticatorConstructor{
	authenticatorAnonymous: newAnonymous,
}

func newAnonymous(plugin config.Plugin) (server.Authenticator, error) {
	var c server.AnonymousConfig
	if err := plugin.Decode(&c); err != nil {
		return nil, err
	}
	return server.Anonymous{}, nil
}

// openAuthenticator builds the authenticator the file selects. A file
// with no auth block selects none, and the server then refuses every
// /api/v1 request: a file means a deployment, and a deployment does not
// accept anonymous callers by omission. A block with settings but no
// name is refused rather than silently running with no authenticator.
func openAuthenticator(file *config.File) (server.Authenticator, error) {
	plugin := file.Auth
	if plugin.Name == "" {
		if len(plugin.Config) != 0 {
			return nil, errors.New("auth.name is required when auth.config is set")
		}
		return nil, nil
	}
	build, err := pick("auth", plugin.Name, authenticators)
	if err != nil {
		return nil, err
	}
	a, err := build(plugin)
	if err != nil {
		return nil, fmt.Errorf("auth: %w", err)
	}
	return a, nil
}

// signerConstructor opens the entity key a signer block selects. dataDir
// is the data directory, for the file plugin's default location.
type signerConstructor func(plugin config.Plugin, dataDir string) (registry.EntitySigner, error)

// The signer plugins: file keeps the key under the data directory and is
// selected when a file has no signer block; memory is the local
// profile's, a fresh key per start.
const (
	defaultSigner = "file"
	signerMemory  = "memory"
)

// entityKeyFile is the key file under the data directory when the file
// block names no path.
const entityKeyFile = "entity.jwk"

var signers = map[string]signerConstructor{
	defaultSigner: openFileSigner,
	signerMemory:  newMemorySigner,
}

func openFileSigner(plugin config.Plugin, dataDir string) (registry.EntitySigner, error) {
	var c registry.FileSignerConfig
	if err := plugin.Decode(&c); err != nil {
		return nil, err
	}
	return registry.OpenFileSigner(cmp.Or(c.Path, filepath.Join(dataDir, entityKeyFile)))
}

func newMemorySigner(plugin config.Plugin, _ string) (registry.EntitySigner, error) {
	var c registry.MemorySignerConfig
	if err := plugin.Decode(&c); err != nil {
		return nil, err
	}
	return registry.NewMemorySigner()
}

// openSigner opens the entity key the file selects; serve has filled in
// the default name.
func openSigner(file *config.File) (registry.EntitySigner, error) {
	open, err := pick("signer", file.Signer.Name, signers)
	if err != nil {
		return nil, err
	}
	s, err := open(file.Signer, file.DataDir)
	if err != nil {
		return nil, fmt.Errorf("signer: %w", err)
	}
	return s, nil
}

// dnsConstructor builds the provider a dns block selects. zone is the
// configured zone, which every provider must hold; dataDir is the data
// directory, for the zonefile plugin's default location.
type dnsConstructor func(plugin config.Plugin, zone, dataDir string) (registry.DNSProvider, error)

// The DNS provider plugins: memory holds the zones in the process and is
// the default, zonefile writes a zone file per zone for a nameserver
// to load.
const (
	dnsProviderMemory   = "memory"
	dnsProviderZonefile = "zonefile"
	defaultDNSProvider  = dnsProviderMemory
)

// zonesDir is the zonefile plugin's directory under the data directory
// when its block names none.
const zonesDir = "zones"

var dnsProviders = map[string]dnsConstructor{
	dnsProviderMemory:   openMemoryDNS,
	dnsProviderZonefile: openZonefileDNS,
}

func openMemoryDNS(plugin config.Plugin, zone, _ string) (registry.DNSProvider, error) {
	var c registry.MemoryDNSConfig
	if err := plugin.Decode(&c); err != nil {
		return nil, err
	}
	return registry.NewMemoryDNSProvider(append([]string{zone}, c.Zones...)...), nil
}

func openZonefileDNS(plugin config.Plugin, zone, dataDir string) (registry.DNSProvider, error) {
	var c zonefile.Config
	if err := plugin.Decode(&c); err != nil {
		return nil, err
	}
	return zonefile.Open(cmp.Or(c.Dir, filepath.Join(dataDir, zonesDir)), append([]string{zone}, c.Zones...), c.Nameserver)
}

// openDNS builds the DNS provider the file selects; serve has filled in
// the default name.
func openDNS(file *config.File) (registry.DNSProvider, error) {
	open, err := pick("dns", file.DNS.Name, dnsProviders)
	if err != nil {
		return nil, err
	}
	d, err := open(file.DNS, file.Zone, file.DataDir)
	if err != nil {
		return nil, fmt.Errorf("dns: %w", err)
	}
	return d, nil
}

// openedLog is what a transparency log constructor returns: the
// registry's TransparencyLog, the server's TransparencyLogReader over the same log,
// and its origin, which the start line names.
type openedLog interface {
	registry.TransparencyLog
	server.TransparencyLogReader
	Origin() string
}

// logConstructor opens the transparency log a tlog block selects. prefix is the log's
// URL, the external URL plus registry.LogPath; dataDir is for the
// plugin's default locations. The scope is the plugin's own setting.
type logConstructor func(ctx context.Context, plugin config.Plugin, dataDir, prefix string) (openedLog, error)

// defaultLog is selected when a file has no tlog block, and is the only
// log plugin.
const defaultLog = "tessera"

// The tessera plugin's locations under the data directory when its block
// names none: the log's directory, the log key and the witness key.
const (
	logDir            = "log"
	logKeyFile        = "log.key"
	logWitnessKeyFile = "log-witness.key"
)

var logs = map[string]logConstructor{
	defaultLog: openTesseraLog,
}

func openTesseraLog(ctx context.Context, plugin config.Plugin, dataDir, prefix string) (openedLog, error) {
	var c tessera.Config
	if err := plugin.Decode(&c); err != nil {
		return nil, err
	}
	return tessera.Open(ctx, tessera.Options{
		Dir:            cmp.Or(c.Dir, filepath.Join(dataDir, logDir)),
		Prefix:         prefix,
		Scope:          c.Scope,
		LogKeyFile:     cmp.Or(c.Key, filepath.Join(dataDir, logKeyFile)),
		WitnessKeyFile: cmp.Or(c.WitnessKey, filepath.Join(dataDir, logWitnessKeyFile)),
	})
}

// openTLog opens the log the file selects at prefix; serve has filled in
// the default name.
func openTLog(ctx context.Context, file *config.File, prefix string) (openedLog, error) {
	open, err := pick("tlog", file.TLog.Name, logs)
	if err != nil {
		return nil, err
	}
	l, err := open(ctx, file.TLog, file.DataDir, prefix)
	if err != nil {
		return nil, fmt.Errorf("tlog: %w", err)
	}
	return l, nil
}

// pick returns table's entry for the plugin name, or an error naming the
// block and listing the names the table knows.
func pick[T any](block, name string, table map[string]T) (T, error) {
	entry, ok := table[name]
	if !ok {
		known := slices.Sorted(maps.Keys(table))
		return entry, fmt.Errorf("unknown %s.name %q (known: %s)", block, name, strings.Join(known, ", "))
	}
	return entry, nil
}

// eventsConstructor builds the event sink an events block selects; nil
// means none.
type eventsConstructor func(plugin config.Plugin) (registry.EventSink, error)

// The event sink plugins: log writes each event to the server's log and
// is the default, none drops them.
const (
	eventsLog     = "log"
	eventsNone    = "none"
	defaultEvents = eventsLog
)

var eventSinks = map[string]eventsConstructor{
	eventsLog:  openLogEvents,
	eventsNone: openNoEvents,
}

func openLogEvents(plugin config.Plugin) (registry.EventSink, error) {
	var c registry.LogEventsConfig
	if err := plugin.Decode(&c); err != nil {
		return nil, err
	}
	return registry.NewLogEventSink(log.Default()), nil
}

func openNoEvents(plugin config.Plugin) (registry.EventSink, error) {
	var c struct{}
	if err := plugin.Decode(&c); err != nil {
		return nil, err
	}
	return nil, nil
}

// openEvents builds the event sink the file selects; serve has filled in
// the default name.
func openEvents(file *config.File) (registry.EventSink, error) {
	open, err := pick("events", file.Events.Name, eventSinks)
	if err != nil {
		return nil, err
	}
	sink, err := open(file.Events)
	if err != nil {
		return nil, fmt.Errorf("events: %w", err)
	}
	return sink, nil
}
