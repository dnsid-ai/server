// Package client is a Go client for the reference contract, generated from
// api/openapi.yaml (ADR 0002). It depends on nothing else of this module, so
// a program that imports it does not pull in the server.
//
// The conformance runner does not use it: a scenario declares its own view
// of the wire, so that the runner cannot agree with the server by
// construction.
package client

//go:generate go tool oapi-codegen -config oapi-codegen.yaml ../api/openapi.yaml
