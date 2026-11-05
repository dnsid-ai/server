package server

import (
	"encoding/json"
	"net/http"
)

// writeJSON encodes v as the JSON body of a response with the given status.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// writePreparedEntry answers a prepare route with the entry's exact bytes,
// which a generated response type would re-encode. It is never cached,
// since the route is authenticated.
func writePreparedEntry(w http.ResponseWriter, entry []byte) error {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, err := w.Write(entry)
	return err
}
