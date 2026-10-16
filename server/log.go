package server

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/dnsid-ai/server/tlog"
)

// Log is the transparency log's read surface as the handlers call it. It
// holds the resources a C2SP tlog-tiles client fetches, the DNSid policy
// document that names the log key, and the scope every record's lr
// carries. *tlog.Log implements it; the interface lives here because this
// package is its only consumer. A read of a resource the log does not
// have returns an error wrapping tlog.ErrNotFound, which the handlers
// answer with 404.
type Log interface {
	// Checkpoint returns the latest signed checkpoint note.
	Checkpoint(ctx context.Context) ([]byte, error)
	// Tile returns the hash tile at level and index. width is the partial
	// width from a ".p/W" path suffix, or 0 for a full tile.
	Tile(ctx context.Context, level, index uint64, width uint8) ([]byte, error)
	// EntriesTile returns the entry bundle at index; width is as for Tile.
	EntriesTile(ctx context.Context, index uint64, width uint8) ([]byte, error)
	// Policy returns the tlog-policy document a verifier needs to trust
	// this log.
	Policy() []byte
	// Scope is the DNSid log scope of every lr reference: public, testnet
	// or private-<name>.
	Scope() string
}

// defaultLogPath is where the log is mounted when Deps.LogPrefix is empty:
// under the base URL, which is also what cmd/dnsid-server defaults to.
const defaultLogPath = "/log"

// Content types the tlog-tiles specification requires: the checkpoint and
// the policy are text, tiles and entry bundles are bytes.
const (
	logTextContentType  = "text/plain; charset=utf-8"
	logBytesContentType = "application/octet-stream"
)

// logPath is the mux path the log's read surface is mounted at: the path of
// the log prefix URL without its trailing slash, so https://registry.test/log
// mounts at /log and https://registry.test at the root. A bare path is
// accepted too. Empty means defaultLogPath. The composition root validates
// the prefix before it gets here, so an unparsable one is a programming
// error.
func logPath(prefix string) string {
	if prefix == "" {
		return defaultLogPath
	}
	u, err := url.Parse(prefix)
	if err != nil {
		panic("server: invalid log prefix " + prefix + ": " + err.Error())
	}
	return strings.TrimSuffix(u.Path, "/")
}

// registerLog mounts the four read resources under path. The entries
// pattern is registered beside the generic tile pattern; the ServeMux
// prefers it for /tile/entries/... because a literal segment is more
// specific than a wildcard.
func (s *server) registerLog(path string) {
	s.mux.HandleFunc("GET "+path+"/checkpoint", s.handleLogCheckpoint)
	s.mux.HandleFunc("GET "+path+"/dnsid-policy", s.handleLogPolicy)
	s.mux.HandleFunc("GET "+path+"/tile/entries/{index...}", s.handleLogEntries)
	s.mux.HandleFunc("GET "+path+"/tile/{level}/{index...}", s.handleLogTile)
}

func (s *server) handleLogCheckpoint(w http.ResponseWriter, r *http.Request) {
	cp, err := s.deps.Log.Checkpoint(r.Context())
	if err != nil {
		writeLogError(w, r, err)
		return
	}
	writeLogResource(w, logTextContentType, cp)
}

func (s *server) handleLogPolicy(w http.ResponseWriter, _ *http.Request) {
	writeLogResource(w, logTextContentType, s.deps.Log.Policy())
}

func (s *server) handleLogTile(w http.ResponseWriter, r *http.Request) {
	level, err := tlog.ParseTileLevel(r.PathValue("level"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	index, width, err := tlog.ParseTileIndex(r.PathValue("index"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	tile, err := s.deps.Log.Tile(r.Context(), level, index, width)
	if err != nil {
		writeLogError(w, r, err)
		return
	}
	writeLogResource(w, logBytesContentType, tile)
}

func (s *server) handleLogEntries(w http.ResponseWriter, r *http.Request) {
	index, width, err := tlog.ParseTileIndex(r.PathValue("index"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	bundle, err := s.deps.Log.EntriesTile(r.Context(), index, width)
	if err != nil {
		writeLogError(w, r, err)
		return
	}
	writeLogResource(w, logBytesContentType, bundle)
}

// writeLogResource serves the bytes as they are. The log surface is not
// JSON, so it does not use the API error shape either.
func writeLogResource(w http.ResponseWriter, contentType string, body []byte) {
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// writeLogError maps a read error: a resource the log does not have is
// 404, anything else is the log's own failure.
func writeLogError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, tlog.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	http.Error(w, "reading the log failed", http.StatusInternalServerError)
}
