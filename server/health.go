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
	"net/http"

	"github.com/dnsid-ai/server/buildinfo"
	"github.com/dnsid-ai/server/server/generated"
)

// GetHealth answers GET /health: liveness only, 200 while the process
// serves. It is readiness too, because the listener opens only after the
// start checks pass and the journal accepts work while the log or DNS is
// failing.
func (s *server) GetHealth(context.Context, generated.GetHealthRequestObject) (generated.GetHealthResponseObject, error) {
	return generated.GetHealth200JSONResponse{Status: generated.HealthResponseStatusOk, Checks: map[string]string{}}, nil
}

// GetVersion answers GET /version.
func (s *server) GetVersion(context.Context, generated.GetVersionRequestObject) (generated.GetVersionResponseObject, error) {
	return generated.GetVersion200JSONResponse{Version: buildinfo.Version, Commit: buildinfo.Commit}, nil
}

// GetOpenAPI answers GET /openapi.json with the contract built into the
// binary, as JSON.
func (s *server) GetOpenAPI(context.Context, generated.GetOpenAPIRequestObject) (generated.GetOpenAPIResponseObject, error) {
	doc, err := generated.GetSpecJSON()
	if err != nil {
		return nil, err
	}
	return contractDocument(doc), nil
}

// contractDocument is the document GetOpenAPI answers, written as embedded
// rather than re-encoded.
type contractDocument []byte

func (d contractDocument) VisitGetOpenAPIResponse(w http.ResponseWriter) error {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, err := w.Write(d)
	return err
}
