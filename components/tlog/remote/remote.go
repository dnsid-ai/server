// Package remote adapts the HTTP submission API of a separately operated tlog.
package remote

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/transparency-dev/tessera/api"
	"github.com/transparency-dev/tessera/api/layout"
	"golang.org/x/mod/sumdb/tlog"

	shared "github.com/dnsid-ai/server/components/tlog"
)

const (
	pollInterval = 250 * time.Millisecond
	maxDocument  = 1 << 20
	maxBundle    = 256 * (65535 + 2)
)

// Config is the remote tlog block. Policy is a trusted local file, not discovery.
type Config struct {
	Prefix string `yaml:"prefix"`
	URL    string `yaml:"url"`
	Scope  string `yaml:"scope"`
	Policy string `yaml:"policy"`
}

// Log submits over HTTP without owning the remote service's lifecycle.
type Log struct {
	prefix, endpoint, origin, scope string
	policy                          c2sptlog.Policy
	document                        []byte
	client                          *http.Client
}

// Open checks the public prefix, transport URL and operator-supplied policy.
// endpoint may be an internal HTTP URL; it need not equal the public prefix.
func Open(prefix, scope, endpoint string, document []byte) (*Log, error) {
	origin, scope, err := shared.Origin(prefix, scope)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(endpoint)
	if err != nil || u == nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return nil, errors.New("remote tlog: url must be an absolute HTTP(S) URL without credentials, query or fragment")
	}
	policy, err := c2sptlog.ParsePolicy(document)
	if err != nil {
		return nil, fmt.Errorf("remote tlog: policy: %w", err)
	}
	if policy.LogVerifier.Name() != origin {
		return nil, fmt.Errorf("remote tlog: policy origin %q, want %q", policy.LogVerifier.Name(), origin)
	}
	if scope == "public" && policy.WitnessQuorum < 1 {
		return nil, errors.New("remote tlog: public scope requires a witness quorum")
	}
	transport := http.DefaultTransport
	if standard, ok := transport.(*http.Transport); ok {
		transport = standard.Clone()
	}
	return &Log{
		prefix: prefix, endpoint: strings.TrimRight(u.String(), "/"), origin: origin, scope: scope,
		policy: policy, document: bytes.Clone(document),
		client: &http.Client{Timeout: 10 * time.Second, Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}, nil
}

func (l *Log) Prefix() string         { return l.prefix }
func (l *Log) Scope() string          { return l.scope }
func (l *Log) Origin() string         { return l.origin }
func (l *Log) PolicyDocument() []byte { return bytes.Clone(l.document) }

// Close releases connections; accepted entries remain the remote service's work.
func (l *Log) Close(context.Context) error { l.client.CloseIdleConnections(); return nil }

func (l *Log) reference() c2sptlog.Reference {
	return c2sptlog.Reference{Scope: l.scope, LogPrefix: l.prefix}
}

type submission struct {
	ID      string `json:"id"`
	Outcome string `json:"outcome"`
	Status  string `json:"status"`
	Index   string `json:"index"`
	Proof   string `json:"proof"`
}

// Append retries exact bytes by their leaf hash and waits for verified inclusion.
// A lost response or cancellation never causes the entry to be rebuilt.
func (l *Log) Append(ctx context.Context, entry []byte) (uint64, error) {
	if len(entry) == 0 || len(entry) > 65535 {
		return 0, errors.New("remote tlog: entry must contain 1 to 65535 bytes")
	}
	var named struct {
		LR string `json:"lr"`
	}
	if err := json.Unmarshal(entry, &named); err != nil {
		return 0, fmt.Errorf("remote tlog: entry: %w", err)
	}
	ref, err := c2sptlog.ParseReference(named.LR)
	if err != nil || ref.LogPrefix != l.prefix || ref.Scope != l.scope {
		return 0, errors.New("remote tlog: entry lr does not name this log and scope")
	}
	h := tlog.RecordHash(entry)
	id := base64.RawURLEncoding.EncodeToString(h[:])
	raw, err := l.request(ctx, http.MethodPost, "/submissions", entry, maxDocument)
	for err == nil {
		var sub submission
		if err := json.Unmarshal(raw, &sub); err != nil {
			return 0, fmt.Errorf("remote tlog: submission response: %w", err)
		}
		if sub.ID != id || sub.Outcome != "accepted" {
			return 0, errors.New("remote tlog: submission response does not confirm this entry's acceptance; retry identical bytes")
		}
		switch sub.Status {
		case "witnessed":
			return l.verifyProof(ref, entry, sub.Index, sub.Proof)
		case "accepted", "included":
		default:
			return 0, fmt.Errorf("remote tlog: unknown submission status %q", sub.Status)
		}
		timer := time.NewTimer(pollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return 0, ctx.Err()
		case <-timer.C:
		}
		// Never follow an untrusted status_url to another destination.
		raw, err = l.request(ctx, http.MethodGet, "/submissions/"+id, nil, maxDocument)
	}
	return 0, err
}

func (l *Log) verifyProof(ref c2sptlog.Reference, entry []byte, index, encoded string) (uint64, error) {
	n, err := strconv.ParseUint(index, 10, 64)
	if err != nil || strconv.FormatUint(n, 10) != index {
		return 0, errors.New("remote tlog: invalid inclusion index")
	}
	verified, err := l.policy.VerifyProof(ref, entry, []byte(encoded))
	if err != nil {
		return 0, fmt.Errorf("remote tlog: inclusion proof: %w", err)
	}
	if verified.Index != n {
		return 0, errors.New("remote tlog: response index differs from proven index")
	}
	return n, nil
}

// Checkpoint returns a checkpoint verified under the configured trust policy.
func (l *Log) Checkpoint(ctx context.Context) ([]byte, error) {
	raw, err := l.request(ctx, http.MethodGet, "/checkpoint", nil, maxDocument)
	if err != nil {
		return nil, err
	}
	if _, err := l.policy.VerifyCheckpoint(l.reference(), raw); err != nil {
		return nil, fmt.Errorf("remote tlog: checkpoint: %w", err)
	}
	return raw, nil
}

func (l *Log) ReadTile(ctx context.Context, level, index uint64, width uint8) ([]byte, error) {
	return l.request(ctx, http.MethodGet, "/"+layout.TilePath(level, index, width), nil, maxDocument)
}

func (l *Log) ReadEntryBundle(ctx context.Context, index uint64, width uint8) ([]byte, error) {
	return l.request(ctx, http.MethodGet, "/"+layout.EntriesPath(index, width), nil, maxBundle)
}

// ReadEntry reads a single bundle, then authenticates its entry with a proof.
func (l *Log) ReadEntry(ctx context.Context, index uint64) ([]byte, error) {
	raw, err := l.Checkpoint(ctx)
	if err != nil {
		return nil, err
	}
	verified, err := l.policy.VerifyCheckpoint(l.reference(), raw)
	if err != nil {
		return nil, err
	}
	size := verified.Checkpoint.Size
	if index >= size {
		return nil, os.ErrNotExist
	}
	bundleIndex := index / layout.EntryBundleWidth
	raw, err = l.ReadEntryBundle(ctx, bundleIndex, layout.PartialTileSize(0, bundleIndex, size))
	if err != nil {
		return nil, err
	}
	var bundle api.EntryBundle
	if err := bundle.UnmarshalText(raw); err != nil {
		return nil, fmt.Errorf("remote tlog: entry bundle: %w", err)
	}
	offset := index % layout.EntryBundleWidth
	if offset >= uint64(len(bundle.Entries)) {
		return nil, errors.New("remote tlog: entry bundle is shorter than its checkpoint")
	}
	entry := bundle.Entries[offset]
	raw, err = l.request(ctx, http.MethodGet, fmt.Sprintf("/proof?index=%d&size=%d", index, size), nil, maxDocument)
	if err != nil {
		return nil, err
	}
	if _, err := l.verifyProof(l.reference(), entry, strconv.FormatUint(index, 10), string(raw)); err != nil {
		return nil, err
	}
	return bytes.Clone(entry), nil
}

// HTTPError preserves the service's outcome and code; failures never delete a journal row.
type HTTPError struct {
	Status  int
	Outcome string `json:"outcome"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("remote tlog: HTTP %d outcome=%q code=%q: %s; retain and retry identical bytes", e.Status, e.Outcome, e.Code, e.Message)
}

func (l *Log) request(ctx context.Context, method, path string, body []byte, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, l.endpoint+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := l.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("remote tlog: %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("remote tlog: reading response: %w", err)
	}
	if int64(len(raw)) > limit {
		return nil, errors.New("remote tlog: response exceeds size limit")
	}
	if resp.StatusCode == http.StatusNotFound && method == http.MethodGet {
		return nil, fmt.Errorf("remote tlog: %s: %w", path, os.ErrNotExist)
	}
	if resp.StatusCode != http.StatusOK && (method != http.MethodPost || resp.StatusCode != http.StatusAccepted) {
		e := &HTTPError{Status: resp.StatusCode}
		_ = json.Unmarshal(raw, e)
		e.Status = resp.StatusCode
		return nil, e
	}
	return raw, nil
}
