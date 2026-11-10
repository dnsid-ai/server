package server

import (
	"context"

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
