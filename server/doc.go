// Package server is the HTTP surface of the Open DNSid Server.
//
// It translates requests into calls on the packages it is handed through
// Deps and writes the results back as JSON. It holds no domain logic; the
// composition root (cmd/dnsid-server) chooses the concrete values and hands
// them to New.
//
// The reference contract is described by api/openapi.yaml (ADR 0002). Its
// request and response types are the api package's; the ServerInterface
// and the route registration are generated into the internal routes
// package, and the handlers are the methods of server that implement that
// interface. New is the only entry point. The spec surface is hand-written.
package server
