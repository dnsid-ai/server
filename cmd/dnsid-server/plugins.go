package main

import (
	"cmp"
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/dnsid-ai/server/config"
	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/sqlite"
)

// One table per replaceable part, from the plugin name in the
// configuration file to the constructor that decodes the block and opens
// the plugin. main
// is the only package that knows every implementation, so the tables
// live here rather than in a registry the implementations join from
// init. A program that imports the module builds its own table with its
// own entries and uses the same loader.

// store is what a store constructor returns: the registry's Store plus
// Close, so serve can release it on shutdown. Close is required here and
// not on registry.Store because the registry never owns the store's
// lifecycle and a transaction handle must not carry a Close. A plugin
// with nothing to release returns nil from a one-line Close.
type store interface {
	registry.Store
	io.Closer
}

// storeConstructor opens the store a plugin block selects. dataDir is the data
// directory, for an implementation whose default location is under it.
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
	s, err := open(plugin, file.Data)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	return s, nil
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
