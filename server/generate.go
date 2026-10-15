package server

// The handler interface, the route registration and the request and
// response types of the reference contract are generated from
// api/openapi.yaml (ADR 0002). Run make generate after changing the document.

//go:generate go run github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@v2.8.0 -config oapi-codegen.yaml ../api/openapi.yaml
