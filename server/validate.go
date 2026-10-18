package server

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/getkin/kin-openapi/openapi3filter"
	nethttpmiddleware "github.com/oapi-codegen/nethttp-middleware"

	"github.com/dnsid-ai/server/server/generated"
)

// requestValidator returns the middleware that checks every request on a
// contract route against api/openapi.yaml before the generated code binds
// it: parameters, body and the schema constraints the generated types do
// not carry, such as enums, lengths and formats. Authentication is not its
// job; the document's security requirements are satisfied by nothing so
// that the server's own middleware decides who may call what.
//
// It panics when the embedded document does not parse, which only a broken
// generated file can cause.
func requestValidator() generated.MiddlewareFunc {
	spec, err := generated.GetSpec()
	if err != nil {
		panic(fmt.Sprintf("server: embedded OpenAPI document: %v", err))
	}
	return nethttpmiddleware.OapiRequestValidatorWithOptions(spec, &nethttpmiddleware.Options{
		Options: openapi3filter.Options{
			AuthenticationFunc: openapi3filter.NoopAuthenticationFunc,
		},
		ErrorHandlerWithOpts: validationError,
	})
}

// validationError answers a request the validator rejected. The status is
// the validator's suggestion: 400 for a request that does not match the
// document, 404 for a route it does not know, which the mux never routes
// here. The message is the first line of the validator's error; the
// remaining lines repeat the schema and the value.
func validationError(_ context.Context, err error, w http.ResponseWriter, _ *http.Request, opts nethttpmiddleware.ErrorHandlerOpts) {
	message, _, _ := strings.Cut(err.Error(), "\n")
	code := "bad_request"
	if opts.StatusCode != http.StatusBadRequest {
		code = http.StatusText(opts.StatusCode)
		code = strings.ToLower(strings.ReplaceAll(code, " ", "_"))
	}
	writeJSON(w, opts.StatusCode, generated.ErrorResponse{Error: code, Message: message})
}
