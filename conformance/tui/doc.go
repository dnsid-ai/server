// Package tui steps through a conformance run at a terminal. It pauses
// the runner before each step, shows every request a step sent and what
// the registry answered, and reads the registry's state through its own
// HTTP surface, so it knows only what a client knows, as the runner does.
//
// It attaches to the runner through godog's scenario and step hooks
// (Stepper), an http.RoundTripper on the Target (Recorder) and a
// StateSource with the HTTP implementation as the default. Run wires the
// three to the model and returns godog's exit code.
package tui
