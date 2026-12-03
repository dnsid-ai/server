// Copyright 2026 Known Systems AI, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers"
	"github.com/getkin/kin-openapi/routers/gorillamux"
	nethttpmiddleware "github.com/oapi-codegen/nethttp-middleware"

	"github.com/dnsid-ai/server/server/generated"
)

// requestValidator returns the middleware that checks every request on a
// contract route against api/openapi.yaml before the generated code binds
// it: parameters, body and the schema constraints the generated types do
// not carry, such as enums, lengths and formats. The validator is
// nethttp-middleware's; this configures it. Authentication is not its
// job: the document's security requirements are satisfied by nothing so
// that the server's own middleware decides who may call what. A request
// with a body and no Content-Type is taken as JSON, since the contract has
// no other body type; a body declared as something else is refused. A
// query parameter the operation does not declare is refused too.
//
// It panics when the embedded document does not parse, which only a broken
// generated file can cause.
func requestValidator() generated.MiddlewareFunc {
	spec, err := generated.GetSpec()
	if err != nil {
		panic(fmt.Sprintf("server: embedded OpenAPI document: %v", err))
	}
	validate := nethttpmiddleware.OapiRequestValidatorWithOptions(spec, &nethttpmiddleware.Options{
		Options: openapi3filter.Options{
			AuthenticationFunc: openapi3filter.NoopAuthenticationFunc,
		},
		ErrorHandlerWithOpts: validationError,
	})
	router, err := gorillamux.NewRouter(spec)
	if err != nil {
		panic(fmt.Sprintf("server: embedded OpenAPI document: %v", err))
	}
	return func(next http.Handler) http.Handler {
		return knownQuery(router, assumeJSON(validate(next)))
	}
}

// knownQuery answers 400 bad_request for a query parameter the operation
// does not declare. A request with no route is left to the validator.
func knownQuery(router routers.Router, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		route, _, err := router.FindRoute(r)
		if err == nil {
			for name := range r.URL.Query() {
				if !declared(route, name) {
					writeJSON(w, http.StatusBadRequest, apiError(codeBadRequest, fmt.Sprintf("query parameter %q is not one this route takes", name)))
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

// declared reports whether the route's operation or path takes the query
// parameter name.
func declared(route *routers.Route, name string) bool {
	for _, params := range []openapi3.Parameters{route.Operation.Parameters, route.PathItem.Parameters} {
		if p := params.GetByInAndName(openapi3.ParameterInQuery, name); p != nil {
			return true
		}
	}
	return false
}

// assumeJSON sets Content-Type to application/json on a request that has a
// body and does not say what it is.
func assumeJSON(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength != 0 && r.Header.Get("Content-Type") == "" {
			r.Header.Set("Content-Type", "application/json")
		}
		next.ServeHTTP(w, r)
	})
}

// validationError answers a request the validator rejected. The status is
// the validator's suggestion: 400 for a request that does not match the
// document, 404 for a route it does not know, which the mux never routes
// here; a body over the limit is 413 whatever it suggests. The message
// is the first line of the validator's error; the remaining lines repeat
// the schema and the value.
func validationError(_ context.Context, err error, w http.ResponseWriter, _ *http.Request, opts nethttpmiddleware.ErrorHandlerOpts) {
	if tooLarge(w, err) {
		return
	}
	message, _, _ := strings.Cut(err.Error(), "\n")
	writeJSON(w, opts.StatusCode, apiError(validationCode(opts.StatusCode), message))
}

// validationCode is the code for a status the validator suggests. Its 500,
// for an embedded document it cannot use, is a fault like a handler's.
func validationCode(status int) errorCode {
	switch status {
	case http.StatusBadRequest:
		return codeBadRequest
	case http.StatusUnauthorized:
		return codeUnauthorized
	case http.StatusNotFound:
		return codeNotFound
	case http.StatusMethodNotAllowed:
		return codeMethodNotAllowed
	default:
		return codeInternal
	}
}

// tooLarge answers 413 and reports true when err is a read past the
// request body limit.
func tooLarge(w http.ResponseWriter, err error) bool {
	var maxErr *http.MaxBytesError
	if !errors.As(err, &maxErr) {
		return false
	}
	writeJSON(w, http.StatusRequestEntityTooLarge, apiError(codeRequestTooLarge, fmt.Sprintf("the request body is larger than %d bytes", maxErr.Limit)))
	return true
}
