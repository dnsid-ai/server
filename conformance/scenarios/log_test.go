package scenarios_test

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/mod/sumdb/note"

	"github.com/dnsid-ai/server/conformance"
	"github.com/dnsid-ai/server/conformance/scenarios"
)

// stubLog serves a C2SP tiled log of fixed entries under /log the way
// dnsid-server does: a checkpoint signed by a fresh Ed25519 note key, the
// policy naming that key, level-0 tiles and entry bundles. Each knob
// introduces one defect; the handlers read them at request time.
type stubLog struct {
	origin  string
	signer  note.Signer
	vkey    string
	entries [][]byte
	tiles   map[string][]byte // "tile/0/<path>" and "tile/entries/<path>"

	policy         string // "" serves 404
	checkpoint     []byte // overrides the signed checkpoint when set
	checkpointType string
	tileType       string
	serveBeyond    bool // answer every tile request with 200
	tamperRoot     bool
}

func newStubLog(t *testing.T, n int) *stubLog {
	t.Helper()
	s := &stubLog{checkpointType: "text/plain; charset=utf-8", tileType: "application/octet-stream", tiles: map[string][]byte{}}
	for i := range n {
		s.entries = append(s.entries, fmt.Appendf(nil, `{"seq":%d}`, i))
	}
	s.origin = "placeholder" // replaced once the server's address is known
	return s
}

// start serves the stub and returns a target whose LogURL points at it.
// The origin, the key name and the policy are derived from the address,
// as a verifier would derive them from the lr tag.
func (s *stubLog) start(t *testing.T) conformance.Target {
	t.Helper()
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	s.origin = strings.TrimPrefix(srv.URL, "http://") + "/log"
	skey, vkey, err := note.GenerateKey(rand.Reader, s.origin)
	if err != nil {
		t.Fatal(err)
	}
	if s.signer, err = note.NewSigner(skey); err != nil {
		t.Fatal(err)
	}
	s.vkey = vkey
	if s.policy == "" {
		s.policy = "log " + vkey + "\nquorum none\n"
	}
	s.buildTiles()

	mux.HandleFunc("GET /log/checkpoint", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", s.checkpointType)
		_, _ = w.Write(s.signedCheckpoint(t))
	})
	mux.HandleFunc("GET /log/dnsid-policy", func(w http.ResponseWriter, _ *http.Request) {
		if s.policy == "404" {
			http.NotFound(w, nil)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(s.policy))
	})
	mux.HandleFunc("GET /log/tile/{rest...}", func(w http.ResponseWriter, r *http.Request) {
		b, ok := s.tiles["tile/"+r.PathValue("rest")]
		if !ok && !s.serveBeyond {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", s.tileType)
		_, _ = w.Write(b)
	})
	return conformance.Target{BaseURL: srv.URL, LogURL: srv.URL + "/log", HTTPClient: srv.Client()}
}

func (s *stubLog) buildTiles() {
	for index := 0; index*256 < len(s.entries); index++ {
		chunk := s.entries[index*256 : min((index+1)*256, len(s.entries))]
		var hashes, bundle []byte
		for _, e := range chunk {
			h := testLeafHash(e)
			hashes = append(hashes, h...)
			bundle = binary.BigEndian.AppendUint16(bundle, uint16(len(e)))
			bundle = append(bundle, e...)
		}
		p := fmt.Sprintf("%03d", index)
		if len(chunk) < 256 {
			p += fmt.Sprintf(".p/%d", len(chunk))
		}
		s.tiles["tile/0/"+p] = hashes
		s.tiles["tile/entries/"+p] = bundle
	}
}

func (s *stubLog) signedCheckpoint(t *testing.T) []byte {
	t.Helper()
	if s.checkpoint != nil {
		return s.checkpoint
	}
	root := testMerkleRoot(s.entries)
	if s.tamperRoot {
		root[0] ^= 1
	}
	text := fmt.Sprintf("%s\n%d\n%s\n", s.origin, len(s.entries), base64.StdEncoding.EncodeToString(root))
	cp, err := note.Sign(&note.Note{Text: text}, s.signer)
	if err != nil {
		t.Fatal(err)
	}
	return cp
}

// testLeafHash and testMerkleRoot are RFC 6962 as written in the RFC, so
// the scenario's own arithmetic is checked against a second copy.
func testLeafHash(e []byte) []byte {
	sum := sha256.Sum256(append([]byte{0}, e...))
	return sum[:]
}

func testMerkleRoot(entries [][]byte) []byte {
	n := len(entries)
	if n == 0 {
		sum := sha256.Sum256(nil)
		return sum[:]
	}
	if n == 1 {
		return testLeafHash(entries[0])
	}
	k := 1
	for k < n {
		k <<= 1
	}
	k >>= 1
	sum := sha256.Sum256(append(append([]byte{1}, testMerkleRoot(entries[:k])...), testMerkleRoot(entries[k:])...))
	return sum[:]
}

func runSpec(t *testing.T, target conformance.Target, id string) (*conformance.Report, conformance.Result) {
	t.Helper()
	r, err := conformance.Run(t.Context(), conformance.Options{
		Target:    target,
		Suites:    []conformance.Suite{conformance.SuiteSpec},
		Scenarios: only(scenarios.All(), "log-checkpoint", "log-tiles"),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, sc := range r.Suites[0].Scenarios {
		if sc.ID == id {
			return r, sc
		}
	}
	t.Fatalf("%s not in report", id)
	return nil, conformance.Result{}
}

func stepNames(res conformance.Result) []string {
	names := make([]string, 0, len(res.Steps))
	for _, s := range res.Steps {
		names = append(names, s.Name)
	}
	return names
}

func TestLogScenariosPass(t *testing.T) {
	wantSteps := map[string][]string{
		"log-checkpoint": {"fetch-policy", "fetch-checkpoint", "signature-verifies", "origin-matches-log-url", "size-and-root"},
		"log-tiles":      {"fetch-checkpoint", "level-0-tiles", "entries-match-tiles", "root-matches-checkpoint", "missing-tile-is-404"},
	}
	for _, n := range []int{0, 1, 3, 256, 300, 1000} {
		t.Run(fmt.Sprintf("%d entries", n), func(t *testing.T) {
			target := newStubLog(t, n).start(t)
			for id, steps := range wantSteps {
				r, got := runSpec(t, target, id)
				if got.Status != conformance.Pass {
					t.Fatalf("%s: status = %s, want PASS: %+v", id, got.Status, got.Steps)
				}
				if names := stepNames(got); strings.Join(names, ",") != strings.Join(steps, ",") {
					t.Fatalf("%s: steps = %v, want %v", id, names, steps)
				}
				if !got.Required() {
					t.Fatalf("%s is not tagged required", id)
				}
				if r.Failed() || r.Unreachable() || len(r.RequiredNotPassed()) != 0 {
					t.Fatalf("report flags wrong: failed=%v unreachable=%v required=%v", r.Failed(), r.Unreachable(), r.RequiredNotPassed())
				}
			}
		})
	}
}

// TestLogCheckpointFails runs the scenario against stubs with one defect
// each and checks the step that catches it.
func TestLogCheckpointFails(t *testing.T) {
	otherKey := func() string {
		_, vkey, err := note.GenerateKey(rand.Reader, "other.test")
		if err != nil {
			t.Fatal(err)
		}
		return vkey
	}
	cases := map[string]struct {
		mutate func(s *stubLog)
		step   string
		detail string
	}{
		"policy without log key":     {func(s *stubLog) { s.policy = "quorum none\n" }, "fetch-policy", "names no log key"},
		"policy without quorum":      {func(s *stubLog) { s.policy = "log " + otherKey() + "\n" }, "fetch-policy", "names no quorum"},
		"policy with two log keys":   {func(s *stubLog) { s.policy = "log " + otherKey() + "\nlog " + otherKey() + "\nquorum none\n" }, "fetch-policy", "second log key"},
		"policy with bad key":        {func(s *stubLog) { s.policy = "log nonsense\nquorum none\n" }, "fetch-policy", "not a signed-note verifier key"},
		"policy unknown directive":   {func(s *stubLog) { s.policy = "log " + otherKey() + "\nkey x\nquorum none\n" }, "fetch-policy", "unknown directive"},
		"checkpoint wrong type":      {func(s *stubLog) { s.checkpointType = "application/octet-stream" }, "fetch-checkpoint", "want text/plain"},
		"checkpoint not a note":      {func(s *stubLog) { s.checkpoint = []byte("not a note") }, "signature-verifies", "does not verify"},
		"signed by another key":      {func(s *stubLog) { s.policy = "log " + otherKey() + "\nquorum none\n" }, "signature-verifies", "does not verify"},
		"origin is another log":      {func(s *stubLog) { s.origin = "other.test/log" }, "origin-matches-log-url", "want"},
		"empty tree with wrong root": {func(s *stubLog) { s.tamperRoot = true }, "size-and-root", "empty tree hash"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			s := newStubLog(t, 0)
			target := s.start(t)
			tc.mutate(s)
			if name == "origin is another log" {
				// Re-key under the new origin so only the origin check can fail.
				skey, vkey, err := note.GenerateKey(rand.Reader, s.origin)
				if err != nil {
					t.Fatal(err)
				}
				s.signer, _ = note.NewSigner(skey)
				s.policy = "log " + vkey + "\nquorum none\n"
			}
			r, got := runSpec(t, target, "log-checkpoint")
			if got.Status != conformance.Fail {
				t.Fatalf("status = %s, want FAIL: %+v", got.Status, got.Steps)
			}
			last := got.Steps[len(got.Steps)-1]
			if last.Name != tc.step || last.Status != conformance.Fail || !strings.Contains(last.Detail, tc.detail) {
				t.Fatalf("failing step = %+v, want %s mentioning %q", last, tc.step, tc.detail)
			}
			if !r.Failed() {
				t.Fatal("report.Failed() = false")
			}
		})
	}
}

func TestLogCheckpointMalformedBody(t *testing.T) {
	cases := map[string]struct{ text, detail string }{
		"two lines":         {"%s\n0\n", "want at least 3"},
		"size not a number": {"%s\nzero\nAAAA\n", "not a decimal integer"},
		"root not base64":   {"%s\n0\n!!!\n", "not base64"},
		"root too short":    {"%s\n0\nAAAA\n", "3 bytes, want 32"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			s := newStubLog(t, 0)
			target := s.start(t)
			cp, err := note.Sign(&note.Note{Text: fmt.Sprintf(tc.text, s.origin)}, s.signer)
			if err != nil {
				t.Fatal(err)
			}
			s.checkpoint = cp
			_, got := runSpec(t, target, "log-checkpoint")
			last := got.Steps[len(got.Steps)-1]
			if got.Status != conformance.Fail || last.Name != "origin-matches-log-url" || !strings.Contains(last.Detail, tc.detail) {
				t.Fatalf("got %s %+v, want FAIL at origin-matches-log-url mentioning %q", got.Status, last, tc.detail)
			}
		})
	}
}

func TestLogTilesFails(t *testing.T) {
	cases := map[string]struct {
		entries int
		mutate  func(s *stubLog)
		step    string
		detail  string
	}{
		"checkpoint wrong type":   {3, func(s *stubLog) { s.checkpointType = "text/html" }, "fetch-checkpoint", "want text/plain"},
		"checkpoint not a note":   {3, func(s *stubLog) { s.checkpoint = []byte("no blank line") }, "fetch-checkpoint", "not a signed note"},
		"empty log serves a tile": {0, func(s *stubLog) { s.serveBeyond = true }, "level-0-tiles", "returned 200, want 404"},
		"tile missing":            {3, func(s *stubLog) { delete(s.tiles, "tile/0/000.p/3") }, "level-0-tiles", "returned 404, want 200"},
		"tile wrong type":         {3, func(s *stubLog) { s.tileType = "text/plain" }, "level-0-tiles", "want application/octet-stream"},
		"tile too short":          {3, func(s *stubLog) { s.tiles["tile/0/000.p/3"] = s.tiles["tile/0/000.p/3"][:40] }, "level-0-tiles", "want 3 hashes"},
		"second tile missing":     {300, func(s *stubLog) { delete(s.tiles, "tile/0/001.p/44") }, "level-0-tiles", "001.p/44 returned 404"},
		"bundle missing":          {3, func(s *stubLog) { delete(s.tiles, "tile/entries/000.p/3") }, "entries-match-tiles", "returned 404, want 200"},
		"bundle truncated":        {3, func(s *stubLog) { s.tiles["tile/entries/000.p/3"] = s.tiles["tile/entries/000.p/3"][:5] }, "entries-match-tiles", "declares"},
		"bundle short": {3, func(s *stubLog) {
			s.tiles["tile/entries/000.p/3"] = s.tiles["tile/entries/000.p/3"][:len(s.entries[0])+2]
		}, "entries-match-tiles", "holds 1 entries, want 3"},
		"entry tampered":      {3, func(s *stubLog) { s.tiles["tile/entries/000.p/3"][3] ^= 1 }, "entries-match-tiles", "hashes to"},
		"tile hash tampered":  {3, func(s *stubLog) { s.tiles["tile/0/000.p/3"][0] ^= 1 }, "entries-match-tiles", "hashes to"},
		"root tampered":       {3, func(s *stubLog) { s.tamperRoot = true }, "root-matches-checkpoint", "checkpoint says"},
		"root tampered empty": {0, func(s *stubLog) { s.tamperRoot = true }, "root-matches-checkpoint", "checkpoint says"},
		"beyond tree served":  {3, func(s *stubLog) { s.serveBeyond = true }, "missing-tile-is-404", "001 returned 200, want 404"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			s := newStubLog(t, tc.entries)
			target := s.start(t)
			tc.mutate(s)
			r, got := runSpec(t, target, "log-tiles")
			if got.Status != conformance.Fail {
				t.Fatalf("status = %s, want FAIL: %+v", got.Status, got.Steps)
			}
			last := got.Steps[len(got.Steps)-1]
			if last.Name != tc.step || last.Status != conformance.Fail || !strings.Contains(last.Detail, tc.detail) {
				t.Fatalf("failing step = %+v, want %s mentioning %q", last, tc.step, tc.detail)
			}
			if !r.Failed() {
				t.Fatal("report.Failed() = false")
			}
		})
	}
}

// TestLogTilesAcceptsFullTileForPartial: the specification lets a log
// answer a partial-tile request with the full tile once it is complete,
// and a log that grew between the checkpoint and the tile fetch does that.
func TestLogTilesAcceptsFullTileForPartial(t *testing.T) {
	s := newStubLog(t, 3)
	target := s.start(t)
	grown := newStubLog(t, 256)
	grown.buildTiles()
	s.tiles["tile/0/000.p/3"] = grown.tiles["tile/0/000"]
	s.tiles["tile/entries/000.p/3"] = grown.tiles["tile/entries/000"]
	if _, got := runSpec(t, target, "log-tiles"); got.Status != conformance.Pass {
		t.Fatalf("status = %s, want PASS: %+v", got.Status, got.Steps)
	}
}

func TestLogPreconditions(t *testing.T) {
	t.Run("no policy", func(t *testing.T) {
		s := newStubLog(t, 0)
		target := s.start(t)
		s.policy = "404"
		r, got := runSpec(t, target, "log-checkpoint")
		if got.Status != conformance.Precondition || got.PreconditionCode != scenarios.CodeLogPolicyUnavailable {
			t.Fatalf("status = %s code = %q: %+v", got.Status, got.PreconditionCode, got.Steps)
		}
		if r.Failed() || r.Unreachable() {
			t.Fatalf("failed=%v unreachable=%v, want neither", r.Failed(), r.Unreachable())
		}
		if missing := r.RequiredNotPassed(); len(missing) != 1 || missing[0].ID != "log-checkpoint" {
			t.Fatalf("RequiredNotPassed = %+v", missing)
		}
		// The tiles scenario needs no policy.
		if _, tiles := runSpec(t, target, "log-tiles"); tiles.Status != conformance.Pass {
			t.Fatalf("log-tiles = %s: %+v", tiles.Status, tiles.Steps)
		}
	})

	t.Run("no log url", func(t *testing.T) {
		// With no --log-url, no agent whose record names the log and no
		// base URL to assume it under, there is nothing to read.
		target := newStubLog(t, 0).start(t)
		target.LogURL, target.BaseURL, target.AgentFQDN = "", "", ""
		for _, id := range []string{"log-checkpoint", "log-tiles"} {
			_, got := runSpec(t, target, id)
			if got.Status != conformance.Precondition || got.PreconditionCode != scenarios.CodeMissingLogURL {
				t.Fatalf("%s: status = %s code = %q", id, got.Status, got.PreconditionCode)
			}
		}
	})

	t.Run("unreachable", func(t *testing.T) {
		srv := httptest.NewServer(http.NotFoundHandler())
		url := srv.URL
		srv.Close()
		for _, id := range []string{"log-checkpoint", "log-tiles"} {
			r, got := runSpec(t, conformance.Target{BaseURL: url, LogURL: url + "/log"}, id)
			if got.Status != conformance.Precondition || got.PreconditionCode != conformance.CodeTargetUnreachable || !r.Unreachable() {
				t.Fatalf("%s: status = %s code = %q", id, got.Status, got.PreconditionCode)
			}
		}
	})
}
