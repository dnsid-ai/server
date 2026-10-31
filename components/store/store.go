// Package store holds what the store's plugins share: an error a plugin
// wraps so a caller can match it whichever plugin returned it.
package store

import "errors"

// ErrMigrationFailed is the error a store returns when it cannot bring a
// database's schema to its own.
var ErrMigrationFailed = errors.New("the database's schema cannot be brought to this server's")
