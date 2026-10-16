package scenarios

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"

	"github.com/dnsid-ai/server/conformance"
)

// Resources of a C2SP tiled log, relative to the log prefix the lr tag
// names, as the tlog-tiles specification lays them out.
const (
	logCheckpointPath = "/checkpoint"
	logPolicyPath     = "/dnsid-policy"
	logTilePrefix     = "/tile/0/"
	logEntriesPrefix  = "/tile/entries/"

	// tileWidth is the number of hashes in a full tile and of entries in
	// a full entry bundle.
	tileWidth = 256
	hashSize  = sha256.Size

	// Content types the tlog-tiles specification requires.
	checkpointMediaType = "text/plain"
	tileMediaType       = "application/octet-stream"
)

// CodeMissingLogURL is the precondition code for a log scenario run with
// no way to find the log: no --log-url, no agent whose record names it,
// and no base URL to assume it under.
const CodeMissingLogURL = "missing_log_url"

// CodeLogPolicyUnavailable is the precondition code for a registry that
// serves no dnsid-policy document. The draft makes the policy optional, and
// without it the runner has no key to verify the checkpoint against.
const CodeLogPolicyUnavailable = "log_policy_unavailable"

// logURL returns the log prefix the scenarios read from. It is --log-url
// when given, otherwise the prefix the agent's record names in lr, which
// is how a relying party finds the log, otherwise <base URL>/log, where
// dnsid-server serves its log by default. With none of those it returns
// the precondition.
func logURL(ctx context.Context, t *conformance.Target) (string, error) {
	switch {
	case t.LogURL != "":
		return strings.TrimRight(t.LogURL, "/"), nil
	case t.AgentFQDN != "":
		rec, err := publishedRecord(ctx, t)
		if err != nil {
			return "", err
		}
		return logPrefixFromRecord(rec)
	case t.BaseURL != "":
		return strings.TrimRight(t.BaseURL, "/") + "/log", nil
	}
	return "", conformance.Preconditionf(CodeMissingLogURL, "the scenario needs --log-url, or --agent-fqdn so the record names the log")
}

// logPrefixFromRecord is the log prefix the record's lr names, with no
// trailing slash, where the log scenarios read checkpoint and tiles.
func logPrefixFromRecord(rec *dnsid.TXTRecord) (string, error) {
	ref, err := c2sptlog.ParseReference(rec.LogRef)
	if err != nil {
		return "", fmt.Errorf("lr %q is not a c2sp-tlog reference: %w", rec.LogRef, err)
	}
	return strings.TrimRight(ref.LogPrefix, "/"), nil
}

// originFromLogURL derives the checkpoint origin a verifier expects from
// the log prefix the way dnsid-go does: host, with its port when given,
// followed by the path. "https://registry.test" gives "registry.test" and
// "http://localhost:8080/log" gives "localhost:8080/log".
func originFromLogURL(prefix string) (string, error) {
	u, err := url.Parse(prefix)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("log URL %q is not an absolute URL", prefix)
	}
	path := u.EscapedPath()
	if path == "/" {
		path = ""
	}
	return u.Host + path, nil
}

// getLogResource fetches one resource under the log prefix and requires
// the status. A 200 is also required to carry the media type the
// specification names for the resource.
func getLogResource(ctx context.Context, t *conformance.Target, rawURL string, wantStatus int, wantType string) (*conformance.Response, error) {
	resp, err := t.GetURL(ctx, rawURL)
	if err != nil {
		return nil, err
	}
	if resp.Status != wantStatus {
		return nil, fmt.Errorf("GET %s returned %d, want %d", rawURL, resp.Status, wantStatus)
	}
	if wantStatus != http.StatusOK {
		return resp, nil
	}
	got, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || got != wantType {
		return nil, fmt.Errorf("GET %s has Content-Type %q, want %s", rawURL, resp.Header.Get("Content-Type"), wantType)
	}
	return resp, nil
}

// checkpointBody is the signed part of a checkpoint: the first three
// lines of the note, per the tlog-checkpoint specification.
type checkpointBody struct {
	Origin string
	Size   uint64
	Root   []byte
}

// parseCheckpointBody parses the note text (the part before the blank
// line that separates the signatures). Lines after the third are
// extension lines a verifier ignores.
func parseCheckpointBody(text string) (checkpointBody, error) {
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if len(lines) < 3 {
		return checkpointBody{}, fmt.Errorf("checkpoint body has %d lines, want at least 3 (origin, size, root)", len(lines))
	}
	size, err := strconv.ParseUint(lines[1], 10, 64)
	if err != nil {
		return checkpointBody{}, fmt.Errorf("checkpoint tree size %q is not a decimal integer", lines[1])
	}
	root, err := base64.StdEncoding.DecodeString(lines[2])
	if err != nil {
		return checkpointBody{}, fmt.Errorf("checkpoint root %q is not base64: %w", lines[2], err)
	}
	if len(root) != hashSize {
		return checkpointBody{}, fmt.Errorf("checkpoint root is %d bytes, want %d", len(root), hashSize)
	}
	if lines[0] == "" {
		return checkpointBody{}, errors.New("checkpoint origin line is empty")
	}
	return checkpointBody{Origin: lines[0], Size: size, Root: root}, nil
}

// unsignedCheckpointText returns the body of a checkpoint note without
// verifying it: everything before the blank line.
func unsignedCheckpointText(note []byte) (string, error) {
	text, _, ok := strings.Cut(string(note), "\n\n")
	if !ok {
		return "", errors.New("checkpoint is not a signed note: no blank line before the signatures")
	}
	return text + "\n", nil
}

// tileIndexPath encodes a tile or entry bundle index the way the
// specification does: zero-padded groups of three digits, every group but
// the last prefixed with "x", joined by "/", so 1234067 is
// "x001/x234/067". A partial tile of width w gets the ".p/w" suffix.
func tileIndexPath(index, width uint64) string {
	parts := []string{fmt.Sprintf("%03d", index%1000)}
	for index /= 1000; index > 0; index /= 1000 {
		parts = append([]string{fmt.Sprintf("x%03d", index%1000)}, parts...)
	}
	p := strings.Join(parts, "/")
	if width < tileWidth {
		p += ".p/" + strconv.FormatUint(width, 10)
	}
	return p
}

// leafHashInput is the plain SHA-256 of an entry's bytes, the entry_hash
// a submission result reports.
func leafHashInput(entry []byte) []byte {
	sum := sha256.Sum256(entry)
	return sum[:]
}

// leafHash is the RFC 6962 leaf hash: SHA-256 over 0x00 and the entry.
func leafHash(entry []byte) []byte {
	h := sha256.New()
	h.Write([]byte{0})
	h.Write(entry)
	return h.Sum(nil)
}

// merkleRoot is the RFC 6962 Merkle tree hash over leaf hashes. The empty
// tree is SHA-256 of nothing, one leaf is its own hash, and a larger tree
// splits at the largest power of two below its size.
func merkleRoot(hashes [][]byte) []byte {
	switch len(hashes) {
	case 0:
		sum := sha256.Sum256(nil)
		return sum[:]
	case 1:
		return hashes[0]
	}
	k := 1
	for k*2 < len(hashes) {
		k *= 2
	}
	h := sha256.New()
	h.Write([]byte{1})
	h.Write(merkleRoot(hashes[:k]))
	h.Write(merkleRoot(hashes[k:]))
	return h.Sum(nil)
}

// parseEntryBundle splits a bundle into its entries: each is a 16-bit
// big-endian length followed by that many bytes, with nothing left over.
func parseEntryBundle(b []byte) ([][]byte, error) {
	var entries [][]byte
	for len(b) > 0 {
		if len(b) < 2 {
			return nil, fmt.Errorf("entry bundle ends with %d stray byte(s) after %d entries", len(b), len(entries))
		}
		n := int(binary.BigEndian.Uint16(b))
		if len(b)-2 < n {
			return nil, fmt.Errorf("entry %d declares %d bytes but only %d remain", len(entries), n, len(b)-2)
		}
		entries = append(entries, b[2:2+n])
		b = b[2+n:]
	}
	return entries, nil
}

// tiles describes the level-0 tiles and entry bundles a tree of the given
// size has: one of width 256 per full 256 entries and one partial tile
// for the remainder. An empty tree has none.
func tiles(size uint64) []tileAddress {
	var out []tileAddress
	for index := uint64(0); index*tileWidth < size; index++ {
		width := min(size-index*tileWidth, tileWidth)
		out = append(out, tileAddress{Index: index, Width: width})
	}
	return out
}

// tileAddress is one level-0 tile: its index and how many hashes (or
// entries) of it the tree covers.
type tileAddress struct {
	Index, Width uint64
}

func (a tileAddress) path() string { return tileIndexPath(a.Index, a.Width) }
