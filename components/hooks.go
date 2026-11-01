// Package components holds the hooks a plugin of any part may implement
// beside its part's interface; the plugins are in its subdirectories.
package components

import "log/slog"

// LoggerApplier is the optional hook of a component that logs. serve
// hands it the server's logger once every part is built, before the
// server starts.
type LoggerApplier interface {
	ApplyLogger(*slog.Logger)
}
