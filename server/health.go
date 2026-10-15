package server

import (
	"net/http"

	"github.com/dnsid-ai/server/buildinfo"
)

// GetHealth implements ServerInterface. Readiness is the same endpoint
// until a readiness seam is wired, so Checks is empty.
func (s *server) GetHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, HealthResponse{Status: "ok", Checks: map[string]string{}})
}

// GetVersion implements ServerInterface.
func (s *server) GetVersion(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, VersionResponse{Version: buildinfo.Version, Commit: buildinfo.Commit})
}
