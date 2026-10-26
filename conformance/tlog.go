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

// tlogReference is the log the record's lr names. Until a registry
// writes the full reference, c2sp-tlog:<scope>:<prefix>#<stream>, lr
// is c2sp-tlog:<prefix>, so what follows the method is taken as the
// prefix of a public log with a placeholder stream.
func tlogReference(lr string) (c2sptlog.Reference, error) {
	if ref, err := c2sptlog.ParseReference(lr); err == nil {
		return ref, nil
	}
	method, prefix, err := dnsidlog.ParseLogRef(lr)
	if err != nil {
		return c2sptlog.Reference{}, fmt.Errorf("the record's lr %q names no log method: %w", lr, err)
	}
	if method != c2sptlog.Method {
		return c2sptlog.Reference{}, fmt.Errorf("the record's lr %q uses the log method %q, which the runner does not read", lr, method)
	}
	return c2sptlog.Reference{Scope: "public", LogPrefix: prefix, StreamID: "-"}, nil
}

// fetchTLogPolicyAndCheckpoint is the When of log-checkpoint: it fetches
// the policy document under the prefix the record's lr names, parses it
// as dnsid-go does, then fetches the checkpoint and keeps it for the
// check.
func (w *world) fetchTLogPolicyAndCheckpoint(ctx context.Context) error {
	if w.record == nil {
		return errors.New("the runner holds no _dnsid record: the feature needs the spec suite's Background")
	}
	ref, err := tlogReference(w.record.LogRef)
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

// readTLogTiles is the When of log-tiles: it fetches and verifies the
// policy document and the checkpoint as log-checkpoint does, then reads
// every entry bundle and level-zero tile the checkpoint's size implies
// through dnsid-go's scanner, which rebuilds the tree and compares its
// root with the checkpoint's. A tile that cannot be fetched ends the step
// here; a tree that does not reproduce the root is kept for the Then.
func (w *world) readTLogTiles(ctx context.Context) error {
	if err := w.fetchTLogPolicyAndCheckpoint(ctx); err != nil {
		return err
	}
	cp, err := verifyCheckpoint(w.tlog, *w.policy, w.checkpoint, time.Now())
	if err != nil {
		return fmt.Errorf("the checkpoint at %s%s %w", w.tlog.LogPrefix, checkpointPath, err)
	}
	policy := *w.policy
	policy.MaxCheckpointAge = checkpointMaxAge
	target := TargetFrom(ctx)
	source, err := c2sptlog.NewScanSource(policy, c2sptlog.ScanSourceConfig{HTTPClient: target.client(), Transport: target.RoundTripper()})
	if err != nil {
		return fmt.Errorf("building the log reader: %w", err)
	}
	entries, err := source.FetchEntriesThrough(ctx, w.tlog, cp.Size)
	var fetchErr *c2sptlog.ResourceFetchError
	switch {
	case errors.As(err, &fetchErr):
		return target.fetchFailure(fetchErr)
	case err != nil:
		w.tlogSize, w.tlogRead, w.scanErr = cp.Size, true, err
	default:
		w.tlogSize, w.tlogRead, w.tlogEntries = cp.Size, true, entries
	}
	return nil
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
