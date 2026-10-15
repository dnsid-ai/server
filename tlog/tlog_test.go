package tlog_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/note"

	"github.com/dnsid-ai/server/tlog"
)

const (
	testOrigin = "registry.test"
	testScope  = "testnet"
)

// openTestLog opens a log in a fresh temp directory with a short checkpoint
// interval so appends settle quickly.
func openTestLog(t *testing.T, dir string) *tlog.Log {
	t.Helper()
	l, err := tlog.Open(t.Context(), tlog.Config{
		Dir:                dir,
		Origin:             testOrigin,
		Scope:              testScope,
		CheckpointInterval: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() {
		if err := l.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return l
}

// verifyCheckpoint opens the checkpoint note against the log's verifier key
// and returns its origin, size and root hash.
func verifyCheckpoint(t *testing.T, cp []byte, verifierKey string) (origin string, size uint64, root []byte) {
	t.Helper()
	v, err := note.NewVerifier(verifierKey)
	if err != nil {
		t.Fatalf("NewVerifier(%q): %v", verifierKey, err)
	}
	n, err := note.Open(cp, note.VerifierList(v))
	if err != nil {
		t.Fatalf("note.Open: %v\ncheckpoint:\n%s", err, cp)
	}
	if len(n.Sigs) != 1 || n.Sigs[0].Name != testOrigin {
		t.Fatalf("checkpoint signatures = %+v, want one by %q", n.Sigs, testOrigin)
	}
	lines := strings.Split(strings.TrimSuffix(n.Text, "\n"), "\n")
	if len(lines) < 3 {
		t.Fatalf("checkpoint body has %d lines, want at least 3:\n%s", len(lines), n.Text)
	}
	size, err = strconv.ParseUint(lines[1], 10, 64)
	if err != nil {
		t.Fatalf("checkpoint size %q: %v", lines[1], err)
	}
	root, err = base64.StdEncoding.DecodeString(lines[2])
	if err != nil {
		t.Fatalf("checkpoint root %q: %v", lines[2], err)
	}
	return lines[0], size, root
}

func TestOpenAppendCheckpoint(t *testing.T) {
	dir := t.TempDir()
	l := openTestLog(t, dir)
	ctx := t.Context()

	if got := l.Origin(); got != testOrigin {
		t.Errorf("Origin() = %q, want %q", got, testOrigin)
	}
	if got := l.Scope(); got != testScope {
		t.Errorf("Scope() = %q, want %q", got, testScope)
	}
	if !strings.HasPrefix(l.VerifierKey(), testOrigin+"+") {
		t.Errorf("VerifierKey() = %q, want a key named %q", l.VerifierKey(), testOrigin)
	}

	// A fresh log publishes an empty checkpoint straight away.
	cp, err := l.Checkpoint(ctx)
	if err != nil {
		t.Fatalf("Checkpoint on empty log: %v", err)
	}
	origin, size, _ := verifyCheckpoint(t, cp, l.VerifierKey())
	if origin != testOrigin || size != 0 {
		t.Fatalf("empty checkpoint origin/size = %q/%d, want %q/0", origin, size, testOrigin)
	}

	entry := []byte(`{"kind":"dnsid.lifecycle","type":"ISSUANCE"}`)
	idx, err := l.Append(ctx, entry)
	if err != nil {
		t.Fatalf("Append: %v", err)
	}
	if idx != 0 {
		t.Fatalf("first Append index = %d, want 0", idx)
	}

	// Append returns only once a published checkpoint covers the entry.
	cp, err = l.Checkpoint(ctx)
	if err != nil {
		t.Fatalf("Checkpoint: %v", err)
	}
	origin, size, root := verifyCheckpoint(t, cp, l.VerifierKey())
	if origin != testOrigin || size != 1 {
		t.Fatalf("checkpoint origin/size = %q/%d, want %q/1", origin, size, testOrigin)
	}
	// With one entry the root is the RFC 6962 leaf hash: SHA-256(0x00 || entry).
	leaf := sha256.Sum256(append([]byte{0}, entry...))
	if !bytes.Equal(root, leaf[:]) {
		t.Errorf("root = %x, want leaf hash %x", root, leaf)
	}

	// The level-0 partial tile of width 1 holds that one leaf hash.
	tile, err := l.Tile(ctx, 0, 0, 1)
	if err != nil {
		t.Fatalf("Tile(0, 0, 1): %v", err)
	}
	if !bytes.Equal(tile, leaf[:]) {
		t.Errorf("tile = %x, want %x", tile, leaf)
	}

	// The entries tile is the C2SP bundle: 2-byte big-endian length then data.
	bundle, err := l.EntriesTile(ctx, 0, 1)
	if err != nil {
		t.Fatalf("EntriesTile(0, 1): %v", err)
	}
	want := binary.BigEndian.AppendUint16(nil, uint16(len(entry)))
	want = append(want, entry...)
	if !bytes.Equal(bundle, want) {
		t.Errorf("entries tile = %x, want %x", bundle, want)
	}

	// Policy document names the log key and needs no witnesses.
	policy := string(l.Policy())
	if !strings.Contains(policy, "log "+l.VerifierKey()+"\n") || !strings.Contains(policy, "quorum none\n") {
		t.Errorf("Policy() = %q, want log key and quorum none", policy)
	}
}

func TestTileNotFound(t *testing.T) {
	l := openTestLog(t, t.TempDir())
	ctx := t.Context()
	if _, err := l.Tile(ctx, 3, 7, 0); !errors.Is(err, tlog.ErrNotFound) {
		t.Errorf("Tile on empty log: err = %v, want ErrNotFound", err)
	}
	if _, err := l.EntriesTile(ctx, 9, 0); !errors.Is(err, tlog.ErrNotFound) {
		t.Errorf("EntriesTile on empty log: err = %v, want ErrNotFound", err)
	}
}

func TestKeyAndLogSurviveReopen(t *testing.T) {
	dir := t.TempDir()
	ctx := t.Context()

	first, err := tlog.Open(ctx, tlog.Config{Dir: dir, Origin: testOrigin, Scope: testScope, CheckpointInterval: 100 * time.Millisecond})
	if err != nil {
		t.Fatalf("first Open: %v", err)
	}
	if _, err := first.Append(ctx, []byte("one")); err != nil {
		t.Fatalf("Append: %v", err)
	}
	key := first.VerifierKey()
	if err := first.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}

	info, err := os.Stat(filepath.Join(dir, "log.key"))
	if err != nil {
		t.Fatalf("key file: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("key file mode = %o, want 600", perm)
	}

	second := openTestLog(t, dir)
	if got := second.VerifierKey(); got != key {
		t.Fatalf("VerifierKey after reopen = %q, want %q", got, key)
	}
	cp, err := second.Checkpoint(ctx)
	if err != nil {
		t.Fatalf("Checkpoint after reopen: %v", err)
	}
	if _, size, _ := verifyCheckpoint(t, cp, key); size != 1 {
		t.Errorf("size after reopen = %d, want 1", size)
	}
	idx, err := second.Append(ctx, []byte("two"))
	if err != nil {
		t.Fatalf("Append after reopen: %v", err)
	}
	if idx != 1 {
		t.Errorf("index after reopen = %d, want 1", idx)
	}
}

func TestOpenRejectsBadConfig(t *testing.T) {
	tests := []struct {
		name string
		cfg  tlog.Config
	}{
		{"no dir", tlog.Config{Origin: testOrigin, Scope: testScope}},
		{"no origin", tlog.Config{Dir: t.TempDir(), Scope: testScope}},
		{"origin with space", tlog.Config{Dir: t.TempDir(), Origin: "bad origin", Scope: testScope}},
		{"no scope", tlog.Config{Dir: t.TempDir(), Origin: testOrigin}},
		{"unknown scope", tlog.Config{Dir: t.TempDir(), Origin: testOrigin, Scope: "staging"}},
		{"bare private scope", tlog.Config{Dir: t.TempDir(), Origin: testOrigin, Scope: "private-"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l, err := tlog.Open(t.Context(), tt.cfg)
			if err == nil {
				_ = l.Close()
				t.Fatal("Open succeeded, want error")
			}
		})
	}
}

func TestOpenAcceptsEveryScope(t *testing.T) {
	for _, scope := range []string{"public", "testnet", "private-acme-1"} {
		t.Run(scope, func(t *testing.T) {
			l, err := tlog.Open(t.Context(), tlog.Config{Dir: t.TempDir(), Origin: testOrigin, Scope: scope})
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			if err := l.Close(); err != nil {
				t.Errorf("Close: %v", err)
			}
		})
	}
}

func TestOriginFromLogPrefix(t *testing.T) {
	tests := []struct {
		prefix  string
		want    string
		wantErr bool
	}{
		{prefix: "https://registry.test", want: "registry.test"},
		{prefix: "https://registry.test/", want: "registry.test"},
		{prefix: "https://log.example/log", want: "log.example/log"},
		{prefix: "http://localhost:8080/tlog", want: "localhost:8080/tlog"},
		{prefix: "https://log.example/log/", wantErr: true},
		{prefix: "https://log.example/log?x=1", wantErr: true},
		{prefix: "https://log.example/log#frag", wantErr: true},
		{prefix: "https://user@log.example", wantErr: true},
		{prefix: "ftp://log.example", wantErr: true},
		{prefix: "log.example", wantErr: true},
		{prefix: "", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.prefix, func(t *testing.T) {
			got, err := tlog.OriginFromLogPrefix(tt.prefix)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestParseTilePath(t *testing.T) {
	levels := []struct {
		in      string
		want    uint64
		wantErr bool
	}{
		{in: "0", want: 0},
		{in: "63", want: 63},
		{in: "64", wantErr: true},
		{in: "x", wantErr: true},
	}
	for _, tt := range levels {
		t.Run("level "+tt.in, func(t *testing.T) {
			got, err := tlog.ParseTileLevel(tt.in)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("got %d, want %d", got, tt.want)
			}
		})
	}

	indexes := []struct {
		in        string
		wantIndex uint64
		wantWidth uint8
		wantErr   bool
	}{
		{in: "000", wantIndex: 0},
		{in: "067", wantIndex: 67},
		{in: "x001/x234/067", wantIndex: 1234067},
		{in: "x001/x234/067.p/8", wantIndex: 1234067, wantWidth: 8},
		{in: "000.p/256", wantErr: true},
		{in: "000.p/0", wantErr: true},
		{in: "x000", wantErr: true},
		{in: "abc", wantErr: true},
	}
	for _, tt := range indexes {
		t.Run("index "+tt.in, func(t *testing.T) {
			idx, width, err := tlog.ParseTileIndex(tt.in)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if idx != tt.wantIndex || width != tt.wantWidth {
				t.Errorf("got %d/%d, want %d/%d", idx, width, tt.wantIndex, tt.wantWidth)
			}
		})
	}
}
