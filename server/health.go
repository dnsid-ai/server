package server

import (
	"net/http"

	"github.com/dnsid-ai/server/api"
	"github.com/dnsid-ai/server/buildinfo"
)

// GetHealth answers GET /health. Readiness is the same endpoint until a
// readiness seam is wired.
func (s *server) GetHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, api.HealthResponse{Status: api.HealthResponseStatusOk, Checks: map[string]string{}})
}

// GetVersion answers GET /version.
func (s *server) GetVersion(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, api.VersionResponse{Version: buildinfo.Version, Commit: buildinfo.Commit})
}
