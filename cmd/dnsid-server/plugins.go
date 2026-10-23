package main

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/dnsid-ai/server/config"
	"github.com/dnsid-ai/server/dnsserver"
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

// openStore opens the store the file selects.
func openStore(file *config.File) (store, error) {
	plugin := file.Store
	plugin.Name = cmp.Or(plugin.Name, defaultStore)
	open, err := pick("store", plugin.Name, stores)
	if err != nil {
		return nil, err
	}
	s, err := open(plugin, file.DataDir)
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

// openSigner opens the entity key the file selects.
func openSigner(file *config.File) (registry.EntitySigner, error) {
	plugin := file.Signer
	plugin.Name = cmp.Or(plugin.Name, defaultSigner)
	open, err := pick("signer", plugin.Name, signers)
	if err != nil {
		return nil, err
	}
	s, err := open(plugin, file.DataDir)
	if err != nil {
		return nil, fmt.Errorf("signer: %w", err)
	}
	return s, nil
}

// dnsPart is what a dns constructor returns: the registry's DNSProvider
// and, for the memory plugin with a listen address, the nameserver that
// serves it, which serve stops on shutdown.
type dnsPart struct {
	provider   registry.DNSProvider
	nameserver *dnsserver.Server
}

func (d dnsPart) Close() error {
	if d.nameserver == nil {
		return nil
	}
	return d.nameserver.Close()
}

// dnsConstructor builds the provider a dns block selects. zone is the
// configured zone, which every provider must hold.
type dnsConstructor func(plugin config.Plugin, zone string) (dnsPart, error)

// dnsProviderMemory is the memory plugin, the default when a file has no
// dns block.
const dnsProviderMemory = "memory"

var dnsProviders = map[string]dnsConstructor{
	dnsProviderMemory: openMemoryDNS,
}

// openMemoryDNS builds the memory provider holding the configured zone
// and the block's zones, and starts the nameserver when the block names a
// listen address.
func openMemoryDNS(plugin config.Plugin, zone string) (dnsPart, error) {
	var c registry.MemoryDNSConfig
	if err := plugin.Decode(&c); err != nil {
		return dnsPart{}, err
	}
	provider := registry.NewMemoryDNSProvider(append([]string{zone}, c.Zones...)...)
	part := dnsPart{provider: provider}
	if c.Listen == "" {
		return part, nil
	}
	ns, err := dnsserver.Listen(c.Listen, provider)
	if err != nil {
		return dnsPart{}, fmt.Errorf("nameserver: %w", err)
	}
	part.nameserver = ns
	return part, nil
}

// openDNS builds the DNS provider the file selects.
func openDNS(file *config.File) (dnsPart, error) {
	plugin := file.DNS
	plugin.Name = cmp.Or(plugin.Name, dnsProviderMemory)
	open, err := pick("dns", plugin.Name, dnsProviders)
	if err != nil {
		return dnsPart{}, err
	}
	d, err := open(plugin, file.Zone)
	if err != nil {
		return dnsPart{}, fmt.Errorf("dns: %w", err)
	}
	return d, nil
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
