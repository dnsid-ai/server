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
	"errors"
	"net/http"
	"os"

	"github.com/transparency-dev/tessera/api/layout"

	"github.com/dnsid-ai/server/registry"
)

// TransparencyLogReader is the transparency log as the read surface
// serves it. It is defined here because this package is its consumer:
// tessera.Log satisfies it, and so would a plugin that proxies a log run
// elsewhere.
type TransparencyLogReader interface {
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

// mountTLog mounts the C2SP read surface under the log path: the
// checkpoint, the hash tiles, the entry bundles and the policy document.
// Each is registered without a method so that it answers 405 itself, as
// the documents do.
func (s *server) mountTLog() {
	s.mux.HandleFunc(registry.LogPath+"/checkpoint", s.tlogCheckpoint)
	s.mux.HandleFunc(registry.LogPath+"/dnsid-policy", s.tlogPolicy)
	s.mux.HandleFunc(registry.LogPath+"/tile/entries/{index...}", s.tlogEntryBundle)
	s.mux.HandleFunc(registry.LogPath+"/tile/{level}/{index...}", s.tlogTile)
}

// tlogRead answers a log route's request that cannot be served: any
// method but GET is 405 with Allow: GET, and a server with no log is 503
// tlog_unavailable. It returns the log to read from, nil when it answered.
func (s *server) tlogRead(w http.ResponseWriter, r *http.Request, what string) TransparencyLogReader {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeJSON(w, http.StatusMethodNotAllowed, s.codes.body(keyMethodNotAllowed,
			"the log's "+what+" is read with GET"))
		return nil
	}
	if s.deps.TransparencyLog == nil {
		writeJSON(w, http.StatusServiceUnavailable, s.codes.body(keyTLogUnavailable,
			"this server serves no transparency log"))
		return nil
	}
	return s.deps.TransparencyLog
}

// tlogCheckpoint answers GET /tlog/checkpoint with the checkpoint as text,
// never cached.
func (s *server) tlogCheckpoint(w http.ResponseWriter, r *http.Request) {
	l := s.tlogRead(w, r, "checkpoint")
	if l == nil {
		return
	}
	cp, err := l.Checkpoint(r.Context())
	switch {
	case errors.Is(err, os.ErrNotExist):
		writeJSON(w, http.StatusServiceUnavailable, s.codes.body(keyTLogUnavailable,
			"the log has not published a checkpoint yet"))
		return
	case err != nil:
		s.codes.responseError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", checkpointCacheControl)
	_, _ = w.Write(cp)
}

// tlogPolicy answers GET /tlog/dnsid-policy with the policy document as
// text, cacheable for five minutes.
func (s *server) tlogPolicy(w http.ResponseWriter, r *http.Request) {
	l := s.tlogRead(w, r, "policy document")
	if l == nil {
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", policyCacheControl)
	_, _ = w.Write(l.PolicyDocument())
}

// tlogTile answers GET /tlog/tile/{level}/{index} with the hash tile, the
// index spelt as c2sp.org/tlog-tiles says (x001/x234/067, .p/8 for a
// partial tile). A path that does not parse, and a tile the log does not
// have, are 404 in the error shape.
func (s *server) tlogTile(w http.ResponseWriter, r *http.Request) {
	l := s.tlogRead(w, r, "tile")
	if l == nil {
		return
	}
	level, index, width, err := layout.ParseTileLevelIndexPartial(r.PathValue("level"), r.PathValue("index"))
	if err != nil {
		s.noTile(w, r)
		return
	}
	s.writeTile(w, r, func(ctx context.Context) ([]byte, error) { return l.ReadTile(ctx, level, index, width) })
}

// tlogEntryBundle answers GET /tlog/tile/entries/{index} with the entry
// bundle, the index spelt and refused as tlogTile spells it.
func (s *server) tlogEntryBundle(w http.ResponseWriter, r *http.Request) {
	l := s.tlogRead(w, r, "entry bundle")
	if l == nil {
		return
	}
	index, width, err := layout.ParseTileIndexPartial(r.PathValue("index"))
	if err != nil {
		s.noTile(w, r)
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
		s.noTile(w, r)
		return
	case err != nil:
		s.codes.responseError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", tileCacheControl)
	_, _ = w.Write(data)
}

// noTile answers a tile or entry bundle path the log does not serve.
func (s *server) noTile(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusNotFound, s.codes.body(keyNotFound, "the log has no tile at "+r.URL.Path))
}
