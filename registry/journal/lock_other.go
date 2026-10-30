//go:build !unix

package journal

import (
	"errors"
	"os"
)

var errLocked = errors.New("locked")

// flock takes no lock: the server runs on Linux, and this keeps the
// package building elsewhere.
func flock(*os.File) error { return nil }
