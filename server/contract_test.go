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
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers"
	"github.com/getkin/kin-openapi/routers/gorillamux"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/server/generated"
)

// contractRouter matches a request to its operation in api/openapi.yaml.
// It is built once; the tests only read it.
var contractRouter = func() routers.Router {
	spec, err := generated.GetSpec()
	if err != nil {
		panic(err)
	}
	router, err := gorillamux.NewRouter(spec)
	if err != nil {
		panic(err)
	}
	return router
}()

// serve runs req through handler and returns the response, checked
// against the document by checkContract.
func serve(t *testing.T, handler http.Handler, req *http.Request) *http.Response {
	t.Helper()
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	resp := rec.Result()
	checkContract(t, req, resp)
	return resp
}

// checkContract checks the answer resp to req against the document when
// req is on a contract route: its status must be one the operation declares and its
// body must match that response's schema. A route the document does not
// know, such as the status document, is not checked; resp's body stays
// readable either way.
func checkContract(t *testing.T, req *http.Request, resp *http.Response) {
	t.Helper()
	route, pathParams, err := contractRouter.FindRoute(req)
	if err != nil {
		return
	}
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, resp.Body.Close())
	require.NoError(t, err)
	resp.Body = io.NopCloser(bytes.NewReader(body))

	input := &openapi3filter.ResponseValidationInput{
		RequestValidationInput: &openapi3filter.RequestValidationInput{
			Request:    req,
			PathParams: pathParams,
			Route:      route,
			Options:    &openapi3filter.Options{AuthenticationFunc: openapi3filter.NoopAuthenticationFunc},
		},
		Status:  resp.StatusCode,
		Header:  resp.Header,
		Options: &openapi3filter.Options{IncludeResponseStatus: true},
	}
	input.SetBodyBytes(body)
	require.NoErrorf(t, openapi3filter.ValidateResponse(req.Context(), input),
		"%s %s: response %d %s is not what the document declares", req.Method, req.URL.Path, resp.StatusCode, body)
}
