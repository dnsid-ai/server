// Package store is what the store's plugins share. A plugin wraps its
// errors in these so a caller can match them whatever the plugin.
package store

import "errors"

// ErrMigrationFailed is the error a store returns when it cannot bring a
// database's schema to its own.
var ErrMigrationFailed = errors.New("store: the database's schema cannot be brought to this server's")
