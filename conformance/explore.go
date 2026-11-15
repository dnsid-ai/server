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

package conformance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	formatlog "github.com/transparency-dev/formats/log"
)

// LogView is a transparency log as the explorer reads it: the checkpoint
// with its verdict, and every entry it covers replayed stream by stream.
type LogView struct {
	// Ref is the log reference the view was read from.
	Ref c2sptlog.Reference
	// Checkpoint is the checkpoint, parsed under the log's key alone.
	Checkpoint *formatlog.Checkpoint
	// RawCheckpoint is the checkpoint as served.
	RawCheckpoint []byte
	// Witnesses counts the cosignatures by witnesses the policy names, of
	// the Quorum it asks for.
	Witnesses, Quorum int
	// CheckpointErr is why the checkpoint fails dnsid-go's acceptance,
	// such as a stale witness timestamp; nil when it passes.
	CheckpointErr error
	// Entries are the entries the checkpoint covers, in log order.
	Entries []LogEntry
	// policy is the policy document, for an inclusion proof.
	policy c2sptlog.Policy
}

// LogEntry is one entry of the log, decoded for display.
type LogEntry struct {
	Index    uint64
	Raw      []byte
	Type     string
	FQDN     string
	StreamID string
	// LR is the log reference the entry names, its stream's.
	LR   string
	Seq  uint64
	Time time.Time
	// Signers are the roles that signed the entry, such as ae and op.
	Signers []string
	// Head is the stream's state after the entry, when its replay applied
	// it; ReplayErr is why it did not.
	Head      *c2sptlog.StreamHead
	ReplayErr error
}

// entryFields are the entry members the explorer lists.
type entryFields struct {
	Type     string                     `json:"type"`
	FQDN     string                     `json:"fqdn"`
	StreamID string                     `json:"stream_id"`
	LR       string                     `json:"lr"`
	Seq      uint64                     `json:"seq"`
	TS       int64                      `json:"ts"`
	Sigs     map[string]json.RawMessage `json:"sigs"`
}

// LogRefFor returns the log reference an agent's status reports, the
// first listed agent's when fqdn is empty, since the reference API names
// a log only through an agent.
func LogRefFor(ctx context.Context, t *Target, fqdn string) (string, error) {
	type agent struct {
		FQDN   string `json:"fqdn"`
		Record struct {
			LR string `json:"lr"`
		} `json:"record"`
	}
	var a agent
	if fqdn == "" {
		var list struct {
			Agents []agent `json:"agents"`
		}
		if err := getJSON(ctx, t, "/v2/agent?limit=1", &list); err != nil {
			return "", err
		}
		if len(list.Agents) == 0 {
			return "", errors.New("the registry lists no agents to learn the log from: name one with --agent-fqdn or the log with --log-ref")
		}
		a = list.Agents[0]
	} else if err := getJSON(ctx, t, "/v2/agent/"+url.PathEscape(fqdn)+"/status", &a); err != nil {
		return "", err
	}
	if a.Record.LR == "" {
		return "", fmt.Errorf("the status of %s reports no record.lr", a.FQDN)
	}
	return a.Record.LR, nil
}

func getJSON(ctx context.Context, t *Target, path string, v any) error {
	status, _, body, err := t.Get(ctx, path)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("GET %s returned HTTP %d, want 200", path, status)
	}
	if err := json.Unmarshal(body, v); err != nil {
		return fmt.Errorf("GET %s returned a body that is not JSON: %w", path, err)
	}
	return nil
}

// ReadLog reads the log lr names: its policy document and checkpoint, then
// every entry the checkpoint covers through dnsid-go's scanner, which
// fails unless the tiles reproduce the checkpoint's root. A checkpoint
// that fails acceptance only for its witnesses or its age is read anyway,
// with the reason in CheckpointErr.
func ReadLog(ctx context.Context, t *Target, lr string) (*LogView, error) {
	ref, err := tlogReference(lr)
	if err != nil {
		return nil, err
	}
	policyRaw, err := fetchOK(ctx, t, ref.LogPrefix+policyPath)
	if err != nil {
		return nil, err
	}
	policy, err := c2sptlog.ParsePolicy(policyRaw)
	if err != nil {
		return nil, fmt.Errorf("the policy document at %s%s does not parse: %w", ref.LogPrefix, policyPath, err)
	}
	raw, err := fetchOK(ctx, t, ref.LogPrefix+checkpointPath)
	if err != nil {
		return nil, err
	}
	origin, err := ref.Origin()
	if err != nil {
		return nil, fmt.Errorf("the log prefix %s derives no origin: %w", ref.LogPrefix, err)
	}
	cp, _, n, err := formatlog.ParseCheckpoint(raw, origin, policy.LogVerifier, policy.WitnessVerifiers...)
	if err != nil {
		return nil, fmt.Errorf("the checkpoint at %s%s does not verify under the log's key: %w", ref.LogPrefix, checkpointPath, err)
	}
	v := &LogView{Ref: ref, Checkpoint: cp, RawCheckpoint: raw, Quorum: policy.WitnessQuorum, policy: policy}
	for _, sig := range n.Sigs {
		if acceptedWitness(policy.WitnessVerifiers, sig) {
			v.Witnesses++
		}
	}
	_, v.CheckpointErr = verifyCheckpoint(ref, policy, raw, time.Now())
	source, err := c2sptlog.NewScanSource(policy, c2sptlog.ScanSourceConfig{HTTPClient: t.client(), Transport: t.RoundTripper()})
	if err != nil {
		return nil, fmt.Errorf("building the log reader: %w", err)
	}
	entries, err := source.FetchEntriesThrough(ctx, ref, cp.Size)
	if fetchErr := (*c2sptlog.ResourceFetchError)(nil); errors.As(err, &fetchErr) {
		return nil, t.fetchFailure(fetchErr)
	}
	if err != nil {
		return nil, fmt.Errorf("dnsid-go's scanner refused the log, whose tiles must reproduce the checkpoint's root: %w", err)
	}
	v.Entries = replay(ctx, entries)
	return v, nil
}

func fetchOK(ctx context.Context, t *Target, rawURL string) ([]byte, error) {
	status, _, body, err := t.Fetch(ctx, rawURL)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("GET %s returned HTTP %d, want 200", rawURL, status)
	}
	return body, nil
}

// replay decodes each entry and replays it after the entries of its
// stream that applied, checking signatures and the chain as dnsid-go's
// CheckAppend does. An entry that does not apply is left out of its
// stream's history, as a relying party skips it.
func replay(ctx context.Context, raw [][]byte) []LogEntry {
	clients := map[string]*c2sptlog.Client{}
	histories := map[string][][]byte{}
	out := make([]LogEntry, len(raw))
	for i, entry := range raw {
		e := LogEntry{Index: uint64(i), Raw: entry}
		var f entryFields
		if err := json.Unmarshal(entry, &f); err != nil {
			e.ReplayErr = fmt.Errorf("the entry is not JSON: %w", err)
			out[i] = e
			continue
		}
		e.Type, e.FQDN, e.StreamID, e.LR, e.Seq = f.Type, f.FQDN, f.StreamID, f.LR, f.Seq
		if f.TS != 0 {
			e.Time = time.Unix(f.TS, 0).UTC()
		}
		for role := range f.Sigs {
			e.Signers = append(e.Signers, role)
		}
		slices.Sort(e.Signers)
		client, ok := clients[f.LR]
		if !ok {
			var err error
			if client, err = c2sptlog.New(f.LR); err != nil {
				e.ReplayErr = fmt.Errorf("the entry's lr %q is not a log reference: %w", f.LR, err)
				out[i] = e
				continue
			}
			clients[f.LR] = client
		}
		head, err := client.CheckAppend(ctx, histories[f.LR], entry)
		if err != nil {
			e.ReplayErr = err
		} else {
			e.Head = &head
			histories[f.LR] = append(histories[f.LR], entry)
		}
		out[i] = e
	}
	return out
}

// Inclusion fetches the entry's inclusion proof from the log, as a
// relying party reads one, and verifies it under the policy document.
// It returns the size of the checkpoint the proof is against.
func (v *LogView) Inclusion(ctx context.Context, t *Target, e LogEntry) (uint64, error) {
	ref, err := tlogReference(e.LR)
	if err != nil {
		return 0, err
	}
	source, err := c2sptlog.NewScanSource(v.policy, c2sptlog.ScanSourceConfig{HTTPClient: t.client(), Transport: t.RoundTripper()})
	if err != nil {
		return 0, fmt.Errorf("building the log reader: %w", err)
	}
	proven, err := source.ReadEvent(ctx, dnsidlog.LogRef(fmt.Sprintf("%s@%d", e.LR, e.Index)))
	if fetchErr := (*c2sptlog.ResourceFetchError)(nil); errors.As(err, &fetchErr) {
		return 0, t.fetchFailure(fetchErr)
	}
	if err != nil {
		return 0, err
	}
	verified, err := v.policy.VerifyProof(ref, e.Raw, proven.Proof)
	if err != nil {
		return 0, err
	}
	return verified.Checkpoint.Size, nil
}
