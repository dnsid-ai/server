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

// serve runs req through handler and returns the response. When the
// request is on a contract route, the response is checked against the
// document first: its status must be one the operation declares and its
// body must match that response's schema. A route the document does not
// know, such as one an option mounted, is served without the check.
func serve(t *testing.T, handler http.Handler, req *http.Request) *http.Response {
	t.Helper()
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	resp := rec.Result()

	route, pathParams, err := contractRouter.FindRoute(req)
	if err != nil {
		return resp
	}
	body, err := io.ReadAll(resp.Body)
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
	return resp
}
