// Package buildinfo carries the version and commit stamped into a binary at
// build time through -ldflags (see the Makefile's GO_LDFLAGS).
package buildinfo

// Version is the binary version. "dev" for unstamped local builds.
var Version = "dev"

// Commit is the short hash of the commit the binary was built from.
// "unknown" for unstamped local builds.
var Commit = "unknown"
