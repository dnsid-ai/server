package server

import (
	"net/http"

	"github.com/dnsid-ai/server/buildinfo"
)

// healthResponse is the JSON body of GET /health. Readiness is the same
// endpoint until a readiness seam is wired.
type healthResponse struct {
	Status string            `json:"status"`
	Checks map[string]string `json:"checks"`
}

// versionResponse is the JSON body of GET /version.
type versionResponse struct {
	Version string `json:"version"`
	Commit  string `json:"commit"`
}

func handleHealth(Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, healthResponse{Status: "ok", Checks: map[string]string{}})
	}
}

func handleVersion(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, versionResponse{Version: buildinfo.Version, Commit: buildinfo.Commit})
}
