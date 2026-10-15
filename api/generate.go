// Package api is the Go form of the reference contract: the request and
// response types and a client, generated from openapi.yaml in this
// directory (ADR 0002). It depends on dnsid-go, whose types it uses for the
// shapes the SDK defines, and on nothing else of this module, so a program
// that imports it does not pull in the server.
//
// The conformance runner does not use it: a scenario declares its own view
// of the wire, so that the runner cannot agree with the server by
// construction.
package api

//go:generate go tool oapi-codegen -config oapi-codegen.yaml openapi.yaml
