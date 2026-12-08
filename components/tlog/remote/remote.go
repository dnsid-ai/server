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
	formatproof "github.com/transparency-dev/formats/proof"
	"github.com/transparency-dev/tessera/api"
	"github.com/transparency-dev/tessera/api/layout"
	"github.com/transparency-dev/tessera/client"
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
	raw, _, err := l.checkpoint(ctx)
	return raw, err
}

func (l *Log) checkpoint(ctx context.Context) ([]byte, uint64, error) {
	raw, err := l.request(ctx, http.MethodGet, "/checkpoint", nil, maxDocument)
	if err != nil {
		return nil, 0, err
	}
	verified, err := l.policy.VerifyCheckpoint(l.reference(), raw)
	if err != nil {
		return nil, 0, fmt.Errorf("remote tlog: checkpoint: %w", err)
	}
	return raw, verified.Checkpoint.Size, nil
}

func (l *Log) ReadTile(ctx context.Context, level, index uint64, width uint8) ([]byte, error) {
	return l.request(ctx, http.MethodGet, "/"+layout.TilePath(level, index, width), nil, maxDocument)
}

func (l *Log) ReadEntryBundle(ctx context.Context, index uint64, width uint8) ([]byte, error) {
	return l.request(ctx, http.MethodGet, "/"+layout.EntriesPath(index, width), nil, maxBundle)
}

// Size returns the verified published size, or zero before publication.
func (l *Log) Size(ctx context.Context) (uint64, error) {
	_, size, err := l.checkpoint(ctx)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	return size, err
}

// Entry is an entry found while scanning a published log range.
type Entry = struct {
	Index uint64
	Entry []byte
}

// Find proves up to limit entries from the inclusive index from; zero means no limit.
// An empty fqdn disables name and JSON filtering, and only checkpoint-covered entries are returned.
func (l *Log) Find(ctx context.Context, fqdn string, from, limit uint64) ([]Entry, error) {
	checkpoint, size, err := l.checkpoint(ctx)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var found []Entry
	for tile := range layout.Range(from, size, size) {
		entries, err := l.readEntries(ctx, tile.Index, tile.Partial)
		if err != nil {
			return nil, err
		}
		for offset, entry := range entries {
			index := tile.Index*layout.EntryBundleWidth + uint64(offset)
			if index < from || index >= size {
				continue
			}
			if fqdn != "" {
				var named struct {
					FQDN string `json:"fqdn"`
				}
				if json.Unmarshal(entry, &named) != nil || !strings.EqualFold(named.FQDN, fqdn) {
					continue
				}
			}
			if err := l.proveEntry(ctx, checkpoint, index, size, entry); err != nil {
				return nil, err
			}
			found = append(found, Entry{Index: index, Entry: bytes.Clone(entry)})
			if limit != 0 && uint64(len(found)) == limit {
				return found, nil
			}
		}
	}
	return found, nil
}

func (l *Log) readEntries(ctx context.Context, index uint64, width uint8) ([][]byte, error) {
	raw, err := l.ReadEntryBundle(ctx, index, width)
	if err != nil {
		return nil, err
	}
	var bundle api.EntryBundle
	if err := bundle.UnmarshalText(raw); err != nil {
		return nil, fmt.Errorf("remote tlog: entry bundle: %w", err)
	}
	want := uint64(layout.EntryBundleWidth)
	if width != 0 {
		want = uint64(width)
	}
	if uint64(len(bundle.Entries)) != want {
		return nil, errors.New("remote tlog: entry bundle length differs from its checkpoint")
	}
	return bundle.Entries, nil
}

func (l *Log) proveEntry(ctx context.Context, checkpoint []byte, index, size uint64, entry []byte) error {
	// Published checkpoints can precede the service's proof archive.
	builder, err := client.NewProofBuilder(ctx, size, l.ReadTile)
	if err != nil {
		return fmt.Errorf("remote tlog: proof tiles: %w", err)
	}
	hashes, err := builder.InclusionProof(ctx, index)
	if err != nil {
		return fmt.Errorf("remote tlog: inclusion path: %w", err)
	}
	p := formatproof.TLogProof{Index: index, Checkpoint: checkpoint, ExtraData: entry}
	for _, hash := range hashes {
		var node [32]byte
		copy(node[:], hash)
		p.Hashes = append(p.Hashes, node)
	}
	if _, err := l.policy.VerifyProof(l.reference(), entry, p.Marshal()); err != nil {
		return fmt.Errorf("remote tlog: inclusion proof: %w", err)
	}
	return nil
}

// HTTPError preserves the service's outcome and code; failures never delete a journal row.
type HTTPError struct {
	Status  int
	Outcome string `json:"outcome"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("remote tlog: HTTP %d outcome=%q code=%q: %s; retain the original journaled bytes", e.Status, e.Outcome, e.Code, e.Message)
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
