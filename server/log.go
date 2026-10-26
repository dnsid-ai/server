package server

import (
	"context"
	"errors"
	"net/http"
	"os"

	"github.com/transparency-dev/tessera/api/layout"

	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/server/generated"
)

// LogReader is the transparency log as the read surface serves it. It is
// defined here because this package is its consumer: tessera.Log satisfies
// it, and so would a plugin that proxies a log run elsewhere.
type LogReader interface {
	// Checkpoint returns the current signed checkpoint with the witness
	// cosignatures the policy document's quorum needs, or os.ErrNotExist
	// when the log has not published one yet.
	Checkpoint(ctx context.Context) ([]byte, error)
	// PolicyDocument is the tlog-policy document a verifier builds its
	// trust in this log from.
	PolicyDocument() []byte
	// ReadTile returns the hash tile at level and index as
	// c2sp.org/tlog-tiles lays it out, width wide when not zero, or
	// os.ErrNotExist when the log has no such tile.
	ReadTile(ctx context.Context, level, index uint64, width uint8) ([]byte, error)
	// ReadEntryBundle returns the entry bundle at index, width wide when
	// not zero, or os.ErrNotExist when the log has no such bundle.
	ReadEntryBundle(ctx context.Context, index uint64, width uint8) ([]byte, error)
}

// The Cache-Control of each log document. The checkpoint is cosigned
// with the time of the read and the tree moves, so it is never cached; a
// tile at a given width never changes once written; the policy document
// changes only when the operator changes the log's keys or witnesses.
const (
	checkpointCacheControl = "no-store"
	tileCacheControl       = "public, max-age=31536000, immutable"
	policyCacheControl     = "public, max-age=300"
)

// codeLogUnavailable is the error code of a log route on a server built
// with no log, or whose log has no checkpoint yet.
const codeLogUnavailable = "log_unavailable"

// mountLog mounts the C2SP read surface under the log path: the
// checkpoint, the hash tiles, the entry bundles and the policy document.
// Each is registered without a method so that it answers 405 itself, as
// the documents do.
func (s *server) mountLog() {
	s.mux.HandleFunc(registry.LogPath+"/checkpoint", s.logCheckpoint)
	s.mux.HandleFunc(registry.LogPath+"/dnsid-policy", s.logPolicy)
	s.mux.HandleFunc(registry.LogPath+"/tile/entries/{index...}", s.logEntryBundle)
	s.mux.HandleFunc(registry.LogPath+"/tile/{level}/{index...}", s.logTile)
}

// logRead answers a log route's request that cannot be served: any
// method but GET is 405 with Allow: GET, and a server with no log is 503
// log_unavailable. It returns the log to read from, nil when it answered.
func (s *server) logRead(w http.ResponseWriter, r *http.Request, what string) LogReader {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeJSON(w, http.StatusMethodNotAllowed, generated.ErrorResponse{Error: codeMethodNotAllowed,
			Message: "the log's " + what + " is read with GET"})
		return nil
	}
	if s.deps.Log == nil {
		writeJSON(w, http.StatusServiceUnavailable, generated.ErrorResponse{Error: codeLogUnavailable,
			Message: "this server serves no transparency log"})
		return nil
	}
	return s.deps.Log
}

// logCheckpoint serves the checkpoint as text, never cached.
func (s *server) logCheckpoint(w http.ResponseWriter, r *http.Request) {
	l := s.logRead(w, r, "checkpoint")
	if l == nil {
		return
	}
	cp, err := l.Checkpoint(r.Context())
	switch {
	case errors.Is(err, os.ErrNotExist):
		writeJSON(w, http.StatusServiceUnavailable, generated.ErrorResponse{Error: codeLogUnavailable,
			Message: "the log has not published a checkpoint yet"})
		return
	case err != nil:
		responseError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", checkpointCacheControl)
	_, _ = w.Write(cp)
}

// logPolicy serves the policy document as text, cacheable for five
// minutes.
func (s *server) logPolicy(w http.ResponseWriter, r *http.Request) {
	l := s.logRead(w, r, "policy document")
	if l == nil {
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", policyCacheControl)
	_, _ = w.Write(l.PolicyDocument())
}

// logTile serves the hash tile at /tlog/tile/{level}/{index}, with the
// index spelt as c2sp.org/tlog-tiles says (x001/x234/067, .p/8 for a
// partial tile). A path that does not parse, and a tile the log does not
// have, are 404 in the error shape.
func (s *server) logTile(w http.ResponseWriter, r *http.Request) {
	l := s.logRead(w, r, "tile")
	if l == nil {
		return
	}
	level, index, width, err := layout.ParseTileLevelIndexPartial(r.PathValue("level"), r.PathValue("index"))
	if err != nil {
		noTile(w, r)
		return
	}
	s.writeTile(w, r, func(ctx context.Context) ([]byte, error) { return l.ReadTile(ctx, level, index, width) })
}

// logEntryBundle serves the entry bundle at /tlog/tile/entries/{index},
// with the index spelt and refused as logTile spells it.
func (s *server) logEntryBundle(w http.ResponseWriter, r *http.Request) {
	l := s.logRead(w, r, "entry bundle")
	if l == nil {
		return
	}
	index, width, err := layout.ParseTileIndexPartial(r.PathValue("index"))
	if err != nil {
		noTile(w, r)
		return
	}
	s.writeTile(w, r, func(ctx context.Context) ([]byte, error) { return l.ReadEntryBundle(ctx, index, width) })
}

// writeTile answers with the bytes read reads, immutable, or 404 when the
// log has no such tile.
func (s *server) writeTile(w http.ResponseWriter, r *http.Request, read func(context.Context) ([]byte, error)) {
	data, err := read(r.Context())
	switch {
	case errors.Is(err, os.ErrNotExist):
		noTile(w, r)
		return
	case err != nil:
		responseError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", tileCacheControl)
	_, _ = w.Write(data)
}

// noTile answers a tile or entry bundle path the log does not serve.
func noTile(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusNotFound, generated.ErrorResponse{Error: codeNotFound, Message: "the log has no tile at " + r.URL.Path})
}
