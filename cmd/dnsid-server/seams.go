package main

import (
	"cmp"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/dnsid-ai/server/config"
	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/sqlite"
)

// One table per seam, from the name in the configuration file to the
// constructor that decodes the block and opens the implementation. main
// is the only package that knows every implementation, so the tables
// live here rather than in a registry the implementations join from
// init. A program that imports the module builds its own table with its
// own entries and uses the same loader.

// store is what a store constructor returns: the registry's Store plus
// Close, so serve can release it on shutdown.
type store interface {
	registry.Store
	Close() error
}

// storeConstructor opens the store a seam selects. dataDir is the data
// directory, for an implementation whose default location is under it.
type storeConstructor func(seam config.Seam, dataDir string) (store, error)

// defaultStore is selected when a file has no store block.
const defaultStore = "sqlite"

// sqliteFile is the database file under the data directory when the
// sqlite block names no path.
const sqliteFile = "registry.db"

var stores = map[string]storeConstructor{
	"sqlite": openSQLite,
}

func openSQLite(seam config.Seam, dataDir string) (store, error) {
	var c sqlite.Config
	if err := seam.Decode(&c); err != nil {
		return nil, err
	}
	return sqlite.Open(cmp.Or(c.Path, filepath.Join(dataDir, sqliteFile)))
}

// openStore opens the store the file selects.
func openStore(file *config.File) (store, error) {
	seam := file.Store
	seam.Name = cmp.Or(seam.Name, defaultStore)
	open, err := pick("store", seam.Name, stores)
	if err != nil {
		return nil, err
	}
	s, err := open(seam, file.Data)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	return s, nil
}

// pick returns table's entry for name, or an error naming the seam and
// listing the names the table knows.
func pick[T any](seam, name string, table map[string]T) (T, error) {
	entry, ok := table[name]
	if !ok {
		known := slices.Sorted(maps.Keys(table))
		return entry, fmt.Errorf("unknown %s.name %q (known: %s)", seam, name, strings.Join(known, ", "))
	}
	return entry, nil
}
