package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dnsid-ai/server/tlog"
)

// fakeLog answers from fixed bytes: a tile or bundle it has no entry for
// is tlog.ErrNotFound, and err, when set, fails every read.
type fakeLog struct {
	checkpoint []byte
	policy     []byte
	tiles      map[string][]byte // "level/index/width"
	bundles    map[string][]byte // "index/width"
	err        error
}

func (f *fakeLog) Checkpoint(context.Context) ([]byte, error) {
	if f.err != nil {
		return nil, f.err
	}
	if f.checkpoint == nil {
		return nil, fmt.Errorf("%w: checkpoint", tlog.ErrNotFound)
	}
	return f.checkpoint, nil
}

func (f *fakeLog) Tile(_ context.Context, level, index uint64, width uint8) ([]byte, error) {
	if f.err != nil {
		return nil, f.err
	}
	t, ok := f.tiles[fmt.Sprintf("%d/%d/%d", level, index, width)]
	if !ok {
		return nil, fmt.Errorf("%w: tile", tlog.ErrNotFound)
	}
	return t, nil
}

func (f *fakeLog) EntriesTile(_ context.Context, index uint64, width uint8) ([]byte, error) {
	if f.err != nil {
		return nil, f.err
	}
	b, ok := f.bundles[fmt.Sprintf("%d/%d", index, width)]
	if !ok {
		return nil, fmt.Errorf("%w: entries", tlog.ErrNotFound)
	}
	return b, nil
}

func (f *fakeLog) Policy() []byte { return f.policy }

func (f *fakeLog) Scope() string { return "testnet" }

func newFakeLog() *fakeLog {
	return &fakeLog{
		checkpoint: []byte("registry.test/log\n0\n47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\n\n— registry.test/log sig\n"),
		policy:     []byte("log registry.test/log+00000000+AAAA\nquorum none\n"),
		tiles: map[string][]byte{
			"0/0/0":       []byte("tile-0-0-full"),
			"0/0/5":       []byte("tile-0-0-partial-5"),
			"1/1234067/8": []byte("tile-1-1234067-partial-8"),
		},
		bundles: map[string][]byte{
			"0/3":    []byte("bundle-0-partial-3"),
			"1000/0": []byte("bundle-1000-full"),
		},
	}
}

func get(t *testing.T, h http.Handler, method, path string) (int, string, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
	body, err := io.ReadAll(rec.Result().Body)
	if err != nil {
		t.Fatal(err)
	}
	return rec.Code, rec.Header().Get("Content-Type"), string(body)
}

func TestLogRoutes(t *testing.T) {
	h := New(Deps{Log: newFakeLog()})
	cases := []struct {
		path        string
		status      int
		contentType string
		body        string
	}{
		{"/log/checkpoint", 200, "text/plain; charset=utf-8", "registry.test/log\n0\n47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\n\n— registry.test/log sig\n"},
		{"/log/dnsid-policy", 200, "text/plain; charset=utf-8", "log registry.test/log+00000000+AAAA\nquorum none\n"},
		{"/log/tile/0/000", 200, "application/octet-stream", "tile-0-0-full"},
		{"/log/tile/0/000.p/5", 200, "application/octet-stream", "tile-0-0-partial-5"},
		{"/log/tile/1/x001/x234/067.p/8", 200, "application/octet-stream", "tile-1-1234067-partial-8"},
		{"/log/tile/entries/000.p/3", 200, "application/octet-stream", "bundle-0-partial-3"},
		{"/log/tile/entries/x001/000", 200, "application/octet-stream", "bundle-1000-full"},
		// Resources the log does not have, and names that cannot be a resource.
		{"/log/tile/0/001", 404, "", ""},
		{"/log/tile/entries/001", 404, "", ""},
		{"/log/tile/0/000.p/0", 404, "", ""},
		{"/log/tile/0/000.p/256", 404, "", ""},
		{"/log/tile/0/abc", 404, "", ""},
		{"/log/tile/0/", 404, "", ""},
		{"/log/tile/64/000", 404, "", ""},
		{"/log/tile/-1/000", 404, "", ""},
		{"/log/tile/entries/", 404, "", ""},
		// The ServeMux's own redirect to the slash form, which is then 404.
		{"/log/tile/entries", 307, "", ""},
		{"/log/tile", 404, "", ""},
		{"/log", 404, "", ""},
		{"/log/", 404, "", ""},
		{"/log/nope", 404, "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			status, contentType, body := get(t, h, http.MethodGet, tc.path)
			if status != tc.status {
				t.Fatalf("status = %d, want %d (body %q)", status, tc.status, body)
			}
			if tc.status != http.StatusOK {
				return
			}
			if contentType != tc.contentType || body != tc.body {
				t.Fatalf("Content-Type %q body %q, want %q %q", contentType, body, tc.contentType, tc.body)
			}
		})
	}
}

func TestLogReadOnly(t *testing.T) {
	h := New(Deps{Log: newFakeLog()})
	for _, path := range []string{"/log/checkpoint", "/log/dnsid-policy", "/log/tile/0/000", "/log/tile/entries/000"} {
		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
			if status, _, _ := get(t, h, method, path); status != http.StatusMethodNotAllowed {
				t.Errorf("%s %s = %d, want 405", method, path, status)
			}
		}
	}
}

func TestLogMissingCheckpointAndFailure(t *testing.T) {
	f := newFakeLog()
	f.checkpoint = nil
	h := New(Deps{Log: f})
	if status, _, _ := get(t, h, http.MethodGet, "/log/checkpoint"); status != http.StatusNotFound {
		t.Fatalf("missing checkpoint = %d, want 404", status)
	}
	f.err = errors.New("disk on fire")
	for _, path := range []string{"/log/checkpoint", "/log/tile/0/000", "/log/tile/entries/000"} {
		if status, _, _ := get(t, h, http.MethodGet, path); status != http.StatusInternalServerError {
			t.Errorf("%s with a failing log = %d, want 500", path, status)
		}
	}
	// The policy needs no read, so it is served regardless.
	if status, _, _ := get(t, h, http.MethodGet, "/log/dnsid-policy"); status != http.StatusOK {
		t.Errorf("policy with a failing log = %d, want 200", status)
	}
}

// TestLogPrefix checks that the mount point follows the configured
// prefix's path, and that a server with no log serves none.
func TestLogPrefix(t *testing.T) {
	cases := []struct {
		name   string
		deps   Deps
		path   string
		status int
	}{
		{"default under /log", Deps{Log: newFakeLog()}, "/log/checkpoint", 200},
		{"prefix with a path", Deps{Log: newFakeLog(), LogPrefix: "https://registry.test/tlog"}, "/tlog/checkpoint", 200},
		{"prefix with a path, default path unused", Deps{Log: newFakeLog(), LogPrefix: "https://registry.test/tlog"}, "/log/checkpoint", 404},
		{"prefix with a trailing slash", Deps{Log: newFakeLog(), LogPrefix: "https://registry.test/tlog/"}, "/tlog/checkpoint", 200},
		{"prefix at the root", Deps{Log: newFakeLog(), LogPrefix: "https://registry.test"}, "/checkpoint", 200},
		{"root prefix serves tiles", Deps{Log: newFakeLog(), LogPrefix: "https://registry.test"}, "/tile/entries/000.p/3", 200},
		{"bare path", Deps{Log: newFakeLog(), LogPrefix: "/mylog"}, "/mylog/dnsid-policy", 200},
		{"no log", Deps{}, "/log/checkpoint", 404},
		{"no log, policy", Deps{}, "/log/dnsid-policy", 404},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if status, _, body := get(t, New(tc.deps), http.MethodGet, tc.path); status != tc.status {
				t.Fatalf("GET %s = %d, want %d (body %q)", tc.path, status, tc.status, body)
			}
		})
	}
}

func TestLogPath(t *testing.T) {
	cases := map[string]string{
		"":                           "/log",
		"https://registry.test":      "",
		"https://registry.test/":     "",
		"https://registry.test/log":  "/log",
		"https://registry.test/log/": "/log",
		"http://localhost:8080/a/b":  "/a/b",
		"/mylog":                     "/mylog",
	}
	for in, want := range cases {
		if got := logPath(in); got != want {
			t.Errorf("logPath(%q) = %q, want %q", in, got, want)
		}
	}
}
