package server

// The handler interface, the route registration and the request and
// response types of the reference contract are generated from
// api/openapi.yaml (ADR 0002). Run make generate after changing the document;
// the generator is the tool dependency pinned in go.mod.

//go:generate go tool oapi-codegen -config oapi-codegen.yaml ../api/openapi.yaml
