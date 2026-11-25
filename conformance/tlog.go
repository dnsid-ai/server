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
	"errors"
	"fmt"
	"net/http"
	"sort"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	formatlog "github.com/transparency-dev/formats/log"
	formatnote "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"
)

// The spec suite's log steps. They start from the record's lr, the way
// a relying party does, and read the log through the C2SP read surface
// under the prefix it names.

// checkpointMaxAge is how old a checkpoint's accepted witness timestamp
// may be: dnsid-go's default freshness rule.
const checkpointMaxAge = 10 * time.Minute

// The documents under the log's prefix, as c2sp.org/tlog-tiles and
// dnsid-go name them.
const (
	policyPath     = "/dnsid-policy"
	checkpointPath = "/checkpoint"
)

// tlogReference is the stream the record's lr names, parsed as
// dnsid-go parses one: c2sp-tlog:<scope>:<prefix>#<stream>.
func tlogReference(lr string) (c2sptlog.Reference, error) {
	ref, err := c2sptlog.ParseReference(lr)
	if err != nil {
		return c2sptlog.Reference{}, fmt.Errorf("the record's lr %q is not a c2sp-tlog reference: %w", lr, err)
	}
	return ref, nil
}

// fetchTLogPolicyAndCheckpoint is the When of log-checkpoint: it fetches
// the policy document under the prefix the record's lr names, parses it
// as dnsid-go does, then fetches the checkpoint and keeps it for the
// check.
func (w *world) fetchTLogPolicyAndCheckpoint(ctx context.Context) error {
	if w.record == nil {
		return errors.New("the runner holds no _dnsid record: the feature needs the spec suite's Background")
	}
	return w.fetchPolicyAndCheckpointFor(ctx, w.record.LogRef)
}

// fetchPolicyAndCheckpointFor is fetchTLogPolicyAndCheckpoint for the
// stream lr names, wherever the runner read it.
func (w *world) fetchPolicyAndCheckpointFor(ctx context.Context, lr string) error {
	ref, err := tlogReference(lr)
	if err != nil {
		return err
	}
	w.tlog = ref
	if err := w.fetch(ctx, ref.LogPrefix+policyPath); err != nil {
		return err
	}
	if err := w.answers(http.StatusOK); err != nil {
		return err
	}
	policy, err := c2sptlog.ParsePolicy(w.raw)
	if err != nil {
		return fmt.Errorf("%s returned a policy document that does not parse: %w", w.what, err)
	}
	w.policy = &policy
	if err := w.fetch(ctx, ref.LogPrefix+checkpointPath); err != nil {
		return err
	}
	if err := w.answers(http.StatusOK); err != nil {
		return err
	}
	w.checkpoint = w.raw
	return nil
}

// checkpointVerifies is the Then of log-checkpoint: the checkpoint the
// When fetched verifies under the policy as verifyCheckpoint checks it.
func (w *world) checkpointVerifies() error {
	if w.policy == nil || w.checkpoint == nil {
		return errors.New("the runner holds no checkpoint: the scenario fetches the policy document and the checkpoint first")
	}
	_, err := verifyCheckpoint(w.tlog, *w.policy, w.checkpoint, time.Now())
	if err != nil {
		return fmt.Errorf("the checkpoint at %s%s %w", w.tlog.LogPrefix, checkpointPath, err)
	}
	return nil
}

// verifyCheckpoint checks raw the way dnsid-go accepts a checkpoint: it
// parses with the policy's log verifier and witness verifiers, its origin
// is the one the reference's prefix derives, and the policy's quorum is
// met by witness cosignatures whose timestamp, the quorum-th earliest, is
// not after now and not older than checkpointMaxAge. A public log needs a
// quorum of at least one. The error reads after "the checkpoint at URL".
func verifyCheckpoint(ref c2sptlog.Reference, policy c2sptlog.Policy, raw []byte, now time.Time) (*formatlog.Checkpoint, error) {
	origin, err := ref.Origin()
	if err != nil {
		return nil, fmt.Errorf("is under a prefix that derives no origin: %w", err)
	}
	cp, _, n, err := formatlog.ParseCheckpoint(raw, origin, policy.LogVerifier, policy.WitnessVerifiers...)
	if err != nil {
		return nil, fmt.Errorf("does not verify under the policy document: %w", err)
	}
	if policy.WitnessQuorum < 1 && ref.Scope == "public" {
		return nil, errors.New("is served under a policy document with no witness quorum, which a public log needs")
	}
	var times []time.Time
	for _, sig := range n.Sigs {
		if !acceptedWitness(policy.WitnessVerifiers, sig) {
			continue
		}
		if ts, err := formatnote.CoSigV1Timestamp(sig); err == nil {
			times = append(times, ts)
		}
	}
	if len(times) < policy.WitnessQuorum {
		return nil, fmt.Errorf("carries %d witness cosignatures the policy accepts, want %d for its quorum", len(times), policy.WitnessQuorum)
	}
	if policy.WitnessQuorum < 1 {
		return cp, nil
	}
	sort.Slice(times, func(i, j int) bool { return times[i].Before(times[j]) })
	accepted := times[policy.WitnessQuorum-1]
	if accepted.After(now) {
		return nil, fmt.Errorf("carries a witness timestamp in the future, %s", accepted.UTC().Format(time.RFC3339))
	}
	if now.Sub(accepted) > checkpointMaxAge {
		return nil, fmt.Errorf("carries a witness timestamp older than ten minutes, %s", accepted.UTC().Format(time.RFC3339))
	}
	return cp, nil
}

// acceptedWitness reports whether sig is by one of the policy's witnesses.
func acceptedWitness(witnesses []note.Verifier, sig note.Signature) bool {
	for _, v := range witnesses {
		if v != nil && v.Name() == sig.Name && v.KeyHash() == sig.Hash {
			return true
		}
	}
	return false
}

// scanner fetches and verifies the policy document and the checkpoint as
// log-checkpoint does and returns dnsid-go's scanner over the log, which
// reads the tiles through the Target, and the checkpoint.
func (w *world) scanner(ctx context.Context) (*c2sptlog.ScanSource, *formatlog.Checkpoint, error) {
	if err := w.fetchTLogPolicyAndCheckpoint(ctx); err != nil {
		return nil, nil, err
	}
	return w.scannerOver(ctx)
}

// scannerOver is scanner for the policy document and checkpoint already
// fetched.
func (w *world) scannerOver(ctx context.Context) (*c2sptlog.ScanSource, *formatlog.Checkpoint, error) {
	cp, err := verifyCheckpoint(w.tlog, *w.policy, w.checkpoint, time.Now())
	if err != nil {
		return nil, nil, fmt.Errorf("the checkpoint at %s%s %w", w.tlog.LogPrefix, checkpointPath, err)
	}
	target := TargetFrom(ctx)
	source, err := c2sptlog.NewScanSource(w.verifyingPolicy(), c2sptlog.ScanSourceConfig{HTTPClient: target.client(), Transport: target.RoundTripper()})
	if err != nil {
		return nil, nil, fmt.Errorf("building the log reader: %w", err)
	}
	return source, cp, nil
}

// verifyingPolicy is the policy document's policy with dnsid-go's
// freshness rule, for the scanner and for an inclusion proof.
func (w *world) verifyingPolicy() c2sptlog.Policy {
	policy := *w.policy
	policy.MaxCheckpointAge = checkpointMaxAge
	return policy
}

// readTLogTiles is the When of log-tiles: it fetches and verifies the
// policy document and the checkpoint as log-checkpoint does, then reads
// every entry bundle and level-zero tile the checkpoint's size implies
// through dnsid-go's scanner, which rebuilds the tree and compares its
// root with the checkpoint's. A tile that cannot be fetched ends the step
// here; a tree that does not reproduce the root is kept for the Then.
func (w *world) readTLogTiles(ctx context.Context) error {
	source, cp, err := w.scanner(ctx)
	if err != nil {
		return err
	}
	entries, err := source.FetchEntriesThrough(ctx, w.tlog, cp.Size)
	var fetchErr *c2sptlog.ResourceFetchError
	switch {
	case errors.As(err, &fetchErr):
		return TargetFrom(ctx).fetchFailure(fetchErr)
	case err != nil:
		w.tlogSize, w.tlogRead, w.scanErr = cp.Size, true, err
	default:
		w.tlogSize, w.tlogRead, w.tlogEntries = cp.Size, true, entries
	}
	return nil
}

// readTLogHistory is the When of log-issuance-entry: it fetches and
// verifies the policy document and the checkpoint as log-checkpoint
// does, reads the agent's entries with their inclusion proofs through
// dnsid-go's scanner, then fetches the ku and ek documents the record
// names and keeps their keys' thumbprints for the Then. A document or a
// tile that cannot be fetched ends the step here; a log that does not
// verify is kept for the Then.
func (w *world) readTLogHistory(ctx context.Context) error {
	source, _, err := w.scanner(ctx)
	if err != nil {
		return err
	}
	history, err := source.RebuildCompleteHistory(ctx, w.tlog, w.fqdn)
	var fetchErr *c2sptlog.ResourceFetchError
	switch {
	case errors.As(err, &fetchErr):
		return TargetFrom(ctx).fetchFailure(fetchErr)
	case err != nil:
		w.tlogRead, w.scanErr = true, err
	default:
		w.tlogRead, w.history = true, history.Entries
	}
	if err := w.fetchFromRecord(ctx, "ku"); err != nil {
		return err
	}
	if _, w.operational, err = w.answersSingleKeyJWKS(http.StatusOK); err != nil {
		return err
	}
	if err := w.fetchFromRecord(ctx, "ek"); err != nil {
		return err
	}
	if _, w.entityThumbprint, err = w.answersSingleKeyJWKS(http.StatusOK); err != nil {
		return err
	}
	return nil
}

// holdsIssuanceEntry is the Then of log-issuance-entry: among the
// agent's entries exactly one is an ISSUANCE in the record's stream; it
// is signed by the entity key and the operational key it names, which
// are the keys the ek and ku documents serve, under the record's gi; and
// its inclusion proof verifies under the policy at its index.
func (w *world) holdsIssuanceEntry(ctx context.Context) error {
	if !w.tlogRead {
		return errors.New("the runner has not read the log: the scenario reads it first")
	}
	if w.scanErr != nil {
		return fmt.Errorf("the log under %s could not be read for %s: %w", w.tlog.LogPrefix, w.fqdn, w.scanErr)
	}
	client, err := c2sptlog.New(w.tlog.String())
	if err != nil {
		return fmt.Errorf("the record's lr %q: %w", w.tlog.String(), err)
	}
	proven, event, err := w.oneIssuanceEntry(client)
	if err != nil {
		return err
	}
	where := fmt.Sprintf("the ISSUANCE entry for %s at index %d under %s", w.fqdn, proven.Index, w.tlog.LogPrefix)
	prepared, _ := client.ParsePreparedEvent(proven.Entry)
	if _, err := client.PreparedEntryBytes(ctx, prepared); err != nil {
		return fmt.Errorf("%s is not signed by both the keys it names: %w", where, err)
	}
	if event.GovernanceID != w.record.GovernanceID {
		return fmt.Errorf("%s names governanceId %q, want the record's gi %q", where, event.GovernanceID, w.record.GovernanceID)
	}
	if event.InitialOperationalThumbprint != w.operational {
		return fmt.Errorf("%s carries an operational key with thumbprint %s, want the ku document's %s", where, event.InitialOperationalThumbprint, w.operational)
	}
	if event.InitialEntityThumbprint != w.entityThumbprint {
		return fmt.Errorf("%s carries an entity key with thumbprint %s, want the ek document's %s", where, event.InitialEntityThumbprint, w.entityThumbprint)
	}
	verified, err := w.verifyingPolicy().VerifyProof(w.tlog, proven.Entry, proven.Proof)
	if err != nil {
		return fmt.Errorf("%s has an inclusion proof the policy refuses: %w", where, err)
	}
	if verified.Index != proven.Index {
		return fmt.Errorf("%s proves index %d, want %d", where, verified.Index, proven.Index)
	}
	return nil
}

// oneIssuanceEntry is the agent's one ISSUANCE entry in the stream
// among the history read, or an error when there is none or more than
// one.
func (w *world) oneIssuanceEntry(client *c2sptlog.Client) (c2sptlog.ProvenEntry, dnsidlog.LogEvent, error) {
	var found []c2sptlog.ProvenEntry
	var events []dnsidlog.LogEvent
	for _, proven := range w.history {
		prepared, err := client.ParsePreparedEvent(proven.Entry)
		if err != nil {
			continue // an entry of another stream, or not a lifecycle event
		}
		event, err := prepared.Event()
		if err != nil || event.Type != dnsidlog.LogEventIssuance || event.Domain != w.fqdn {
			continue
		}
		found, events = append(found, proven), append(events, event)
	}
	switch len(found) {
	case 0:
		return c2sptlog.ProvenEntry{}, dnsidlog.LogEvent{}, fmt.Errorf("the log under %s holds no ISSUANCE entry for %s in its stream among the %d entries that name the agent", w.tlog.LogPrefix, w.fqdn, len(w.history))
	case 1:
		return found[0], events[0], nil
	default:
		return c2sptlog.ProvenEntry{}, dnsidlog.LogEvent{}, fmt.Errorf("the log under %s holds %d ISSUANCE entries for %s in its stream, want exactly one", w.tlog.LogPrefix, len(found), w.fqdn)
	}
}

// streamHoldsOneIssuance is the Then of tlog-issuance-replay: the stream
// the agent's status names holds exactly one ISSUANCE entry for it, read
// as log-issuance-entry reads it, so a second submit that appended again
// fails.
func (w *world) streamHoldsOneIssuance(ctx context.Context) error {
	lr, _ := w.publication["log_ref"].(string)
	if lr == "" {
		return errors.New("the status published no publication_config.log_ref to read the stream from")
	}
	if err := w.fetchPolicyAndCheckpointFor(ctx, lr); err != nil {
		return err
	}
	source, _, err := w.scannerOver(ctx)
	if err != nil {
		return err
	}
	w.fqdn = w.agent.domain
	history, err := source.RebuildCompleteHistory(ctx, w.tlog, w.fqdn)
	var fetchErr *c2sptlog.ResourceFetchError
	switch {
	case errors.As(err, &fetchErr):
		return TargetFrom(ctx).fetchFailure(fetchErr)
	case err != nil:
		return fmt.Errorf("the log under %s could not be read for %s: %w", w.tlog.LogPrefix, w.fqdn, err)
	}
	w.history = history.Entries
	client, err := c2sptlog.New(w.tlog.String())
	if err != nil {
		return fmt.Errorf("the status's log_ref %q: %w", lr, err)
	}
	_, _, err = w.oneIssuanceEntry(client)
	return err
}

// tilesReproduceRoot is the Then of log-tiles: the scan rebuilt the tree
// the checkpoint signs, and the entry bundles held as many entries as
// the checkpoint's size.
func (w *world) tilesReproduceRoot() error {
	if !w.tlogRead {
		return errors.New("the runner has not read the log: the scenario reads the tiles and entry bundles first")
	}
	if w.scanErr != nil {
		return fmt.Errorf("the tiles and entry bundles under %s do not reproduce the checkpoint's root: %w", w.tlog.LogPrefix, w.scanErr)
	}
	if uint64(len(w.tlogEntries)) != w.tlogSize {
		return fmt.Errorf("the entry bundles under %s hold %d entries, want the checkpoint's size %d", w.tlog.LogPrefix, len(w.tlogEntries), w.tlogSize)
	}
	return nil
}

// tlogPath sends method to path under the log prefix the agent's status
// names in publication_config.log_ref, as a published URL is reached.
func (w *world) tlogPath(ctx context.Context, method, path string) error {
	lr, err := w.publishedURL(ctx, "publication_config.log_ref")
	if err != nil {
		return err
	}
	ref, err := tlogReference(lr)
	if err != nil {
		return err
	}
	rawURL := ref.LogPrefix + "/" + path
	status, header, raw, err := TargetFrom(ctx).sendTo(ctx, method, rawURL)
	return w.sent(method+" "+rawURL, status, header, raw, err)
}

// fetchTLogPath is the When that GETs a path under the log.
func (w *world) fetchTLogPath(ctx context.Context, path string) error {
	return w.tlogPath(ctx, http.MethodGet, path)
}

// postTLogPath is the When that POSTs an empty body to a path under the log.
func (w *world) postTLogPath(ctx context.Context, path string) error {
	return w.tlogPath(ctx, http.MethodPost, path)
}

// allowsGETAlone checks that the last answer's Allow header names GET
// and no other method.
func (w *world) allowsGETAlone() error {
	if got := w.header.Get("Allow"); got != http.MethodGet {
		return fmt.Errorf("%s returned Allow %q, want %q", w.what, got, http.MethodGet)
	}
	return nil
}
