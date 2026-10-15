// Package server is the HTTP surface of the Open DNSid Server.
//
// It translates requests into calls on the packages it is handed through
// Deps and writes the results back as JSON. It holds no domain logic; the
// composition root (cmd/dnsid-server) chooses the concrete values and hands
// them to New.
//
// The reference contract is described by api/openapi.yaml. Its types, the
// ServerInterface and the route registration are generated from the
// document into openapi.gen.go (ADR 0002); the handlers are the methods of
// server that implement the interface. The spec surface is hand-written.
//
// New is the only entry point. The exported Handler, HandlerFromMux,
// HandlerWithOptions and ServerInterfaceWrapper in openapi.gen.go are the
// generator's plumbing, which New calls; they bypass Deps and the options.
package server
