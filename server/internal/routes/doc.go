// Package routes is the server side of the reference contract, generated
// from api/openapi.yaml (ADR 0002): the ServerInterface the server
// implements, the parameter structs of each operation, and the ServeMux
// registration. It is internal so that the generator's plumbing is not part
// of the server package's API; server.New is the only entry point.
//
// Every schema type here is an alias: the shapes dnsid-go defines bind to
// dnsid-go through x-go-type in the document, and the rest bind to the api
// package through overlay.yaml, so the module has one definition of each.
// alias_test.go fails when a schema is generated as its own type.
package routes

//go:generate go tool oapi-codegen -config oapi-codegen.yaml ../../../api/openapi.yaml
