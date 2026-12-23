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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
)

// The agent-revoke feature's steps: the runner revokes or cancels the
// agent through the reference API and reads what the registry answers,
// the agent's documents and its stream in the log.

// The reference API's lifecycle routes for an agent.
func revokePath(fqdn string) string { return "/v2/agent/" + url.PathEscape(fqdn) + "/revoke" }
func cancelPath(fqdn string) string { return "/v2/agent/" + url.PathEscape(fqdn) + "/cancel" }

// revoke posts the revoke route with the reason.
func (w *world) revoke(ctx context.Context, reason string) error {
	return w.revokeStream(ctx, reason, "")
}

// revokeOwnStream revokes the agent naming its own stream_id.
func (w *world) revokeOwnStream(ctx context.Context, reason string) error {
	return w.revokeStream(ctx, reason, w.agent.streamID)
}

// revokePreviousStream revokes the agent's name naming the stream_id of
// the registration it replaced.
func (w *world) revokePreviousStream(ctx context.Context, reason string) error {
	stream, err := w.previousStream()
	if err != nil {
		return err
	}
	return w.revokeStream(ctx, reason, stream)
}

// cancelPreviousStream cancels the agent's name naming the stream_id of
// the registration it replaced.
func (w *world) cancelPreviousStream(ctx context.Context) error {
	stream, err := w.previousStream()
	if err != nil {
		return err
	}
	return w.postLifecycle(ctx, cancelPath(w.agent.fqdn), stream, nil)
}

// previousStream is the stream_id of the registration the agent replaced.
func (w *world) previousStream() (string, error) {
	if w.previous == nil || w.previous.streamID == "" {
		return "", errors.New("no registration replaced an agent: the scenario registers its domain again first")
	}
	return w.previous.streamID, nil
}

// revokeUnknownMember revokes the agent with a body that also carries a
// member the contract does not define.
func (w *world) revokeUnknownMember(ctx context.Context, reason string) error {
	data, err := json.Marshal(map[string]string{"reason": reason, "comment": "not in the contract"})
	if err != nil {
		return fmt.Errorf("encoding the revoke: %w", err)
	}
	return w.postLifecycle(ctx, revokePath(w.agent.fqdn), "", data)
}

// revokeStream posts the revoke route with the reason, and with stream as
// stream_id when it is not empty.
func (w *world) revokeStream(ctx context.Context, reason, stream string) error {
	data, err := json.Marshal(map[string]string{"reason": reason})
	if err != nil {
		return fmt.Errorf("encoding the revoke: %w", err)
	}
	return w.postLifecycle(ctx, revokePath(w.agent.fqdn), stream, data)
}

// cancel posts the cancel route with no body.
func (w *world) cancel(ctx context.Context) error {
	return w.postLifecycle(ctx, cancelPath(w.agent.fqdn), "", nil)
}

// postLifecycle posts a lifecycle route with body, adding stream as
// stream_id when it is not empty.
func (w *world) postLifecycle(ctx context.Context, path, stream string, body []byte) error {
	if stream != "" {
		path += "?" + url.Values{"stream_id": {stream}}.Encode()
	}
	status, header, raw, err := TargetFrom(ctx).Post(ctx, path, body)
	return w.sent("POST "+path, status, header, raw, err)
}

// hasRevoked is the Given that revokes the agent and keeps the answer.
func (w *world) hasRevoked(ctx context.Context, reason string) error {
	if err := w.revoke(ctx, reason); err != nil {
		return err
	}
	return w.keepLifecycle()
}

// hasCancelled is the Given that cancels the agent and keeps the answer.
func (w *world) hasCancelled(ctx context.Context) error {
	if err := w.cancel(ctx); err != nil {
		return err
	}
	return w.keepLifecycle()
}

// keepLifecycle checks a lifecycle route's 200 and keeps its body for a
// later comparison.
func (w *world) keepLifecycle() error {
	if err := w.answers(http.StatusOK); err != nil {
		return err
	}
	if w.bodyErr != nil {
		return fmt.Errorf("%s body is not the expected JSON: %w", w.what, w.bodyErr)
	}
	w.lifecycle = w.body
	return nil
}

// answersSameLifecycle checks the status and that the body is the one
// the earlier revoke, cancel or retire answered, field for field.
func (w *world) answersSameLifecycle(want int) error {
	if w.lifecycle == nil {
		return errors.New("the runner holds no earlier answer: the scenario revokes, cancels or retires the agent first")
	}
	if err := w.answers(want); err != nil {
		return err
	}
	if w.bodyErr != nil {
		return fmt.Errorf("%s body is not the expected JSON: %w", w.what, w.bodyErr)
	}
	before, _ := json.Marshal(w.lifecycle)
	now, _ := json.Marshal(w.body)
	if !bytes.Equal(before, now) {
		return fmt.Errorf("%s returned %s, want the earlier answer %s", w.what, now, before)
	}
	return nil
}

// answersTombstone checks the operational key document of a revoked
// agent: the status is want, the body is JSON saying the key is revoked
// and naming the specification's reason.
func (w *world) answersTombstone(want int, reason string) error {
	if err := w.answers(want); err != nil {
		return err
	}
	if ct, _, err := mime.ParseMediaType(w.header.Get("Content-Type")); err != nil || ct != "application/json" {
		return fmt.Errorf("%s returned Content-Type %q, want application/json", w.what, w.header.Get("Content-Type"))
	}
	if w.bodyErr != nil {
		return fmt.Errorf("%s returned a body that is not JSON: %w", w.what, w.bodyErr)
	}
	if got, _ := w.body["status"].(string); got != "revoked" {
		return fmt.Errorf("%s returned status %q, want \"revoked\"", w.what, got)
	}
	if got, _ := w.body["reason"].(string); got != reason {
		return fmt.Errorf("%s returned reason %q, want %q", w.what, got, reason)
	}
	return nil
}

// answersRevokedStatusDocument checks the status document as
// statusDocument reads it, in state REVOKED with the reason given.
func (w *world) answersRevokedStatusDocument(want int, reason string) error {
	doc, err := w.statusDocument(want)
	if err != nil {
		return err
	}
	if doc.State != dnsid.AgentStateRevoked {
		return fmt.Errorf("%s returned state %q, want %q", w.what, doc.State, dnsid.AgentStateRevoked)
	}
	if doc.RevocationReason != reason {
		return fmt.Errorf("%s returned revocationReason %q, want %q", w.what, doc.RevocationReason, reason)
	}
	return nil
}

// cacheDirectives is the last answer's Cache-Control as RFC 9111 reads
// it: every field line, each directive trimmed and in lower case.
func (w *world) cacheDirectives() (directives []string, got string) {
	lines := w.header.Values("Cache-Control")
	for _, line := range lines {
		for _, d := range strings.Split(line, ",") {
			directives = append(directives, strings.ToLower(strings.TrimSpace(d)))
		}
	}
	return directives, strings.Join(lines, ", ")
}

// cacheableFor checks that the last answer lets a shared cache keep it
// for the given number of seconds.
func (w *world) cacheableFor(seconds int) error {
	directives, got := w.cacheDirectives()
	want := fmt.Sprintf("max-age=%d", seconds)
	if !slices.Contains(directives, "public") || !slices.Contains(directives, want) {
		return fmt.Errorf("%s returned Cache-Control %q, want public and %s", w.what, got, want)
	}
	return nil
}

// revalidatedOnUse checks that the last answer carries no-cache or
// no-store, so no cache answers with it without asking the registry.
func (w *world) revalidatedOnUse() error {
	directives, got := w.cacheDirectives()
	if !slices.Contains(directives, "no-cache") && !slices.Contains(directives, "no-store") {
		return fmt.Errorf("%s returned Cache-Control %q, want no-cache or no-store", w.what, got)
	}
	return nil
}

// readStream verifies the agent's history in the stream its status names
// through dnsid-go's client, which checks each entry's inclusion proof,
// signatures and chain. A tile that cannot be fetched ends the step; a
// history that does not verify is kept for the Then.
func (w *world) readStream(ctx context.Context) error {
	lr, err := w.publishedURL(ctx, "record.lr")
	if err != nil {
		return err
	}
	if err := w.fetchPolicyAndCheckpointFor(ctx, lr); err != nil {
		return err
	}
	source, _, err := w.scannerOver(ctx)
	if err != nil {
		return err
	}
	w.fqdn = w.agent.fqdn
	proven, err := source.RebuildHistory(ctx, w.tlog, w.fqdn)
	var fetchErr *c2sptlog.ResourceFetchError
	switch {
	case errors.As(err, &fetchErr):
		return TargetFrom(ctx).fetchFailure(fetchErr)
	case err != nil:
		w.tlogRead, w.scanErr = true, err
		return nil
	}
	proven = inStream(proven, w.tlog.StreamID)
	w.tlogRead, w.history = true, proven
	if len(proven) == 0 {
		w.events = nil
		return nil
	}
	client, err := c2sptlog.New(w.tlog.String(), c2sptlog.WithSource(source), c2sptlog.WithPolicy(w.verifyingPolicy()))
	if err != nil {
		return fmt.Errorf("the record.lr %q: %w", lr, err)
	}
	w.events, w.scanErr = client.RebuildHistory(ctx, w.fqdn)
	return nil
}

// inStream keeps the entries whose lr names stream. The scanner returns
// every entry for the name, which holds an earlier registration's stream
// too once the name is registered again.
func inStream(entries []c2sptlog.ProvenEntry, stream string) []c2sptlog.ProvenEntry {
	var kept []c2sptlog.ProvenEntry
	for _, e := range entries {
		var named struct {
			LR string `json:"lr"`
		}
		if json.Unmarshal(e.Entry, &named) != nil {
			continue
		}
		if ref, err := c2sptlog.ParseReference(named.LR); err == nil && ref.StreamID == stream {
			kept = append(kept, e)
		}
	}
	return kept
}

// holdsRevocationEntry is the Then of revoke-log: a REVOCATION with the
// reason, as holdsClosingEntry checks it.
func (w *world) holdsRevocationEntry(reason string) error {
	return w.holdsClosingEntry(dnsidlog.LogEventRevocation, reason)
}

// holdsRetirementEntry is the Then of retirement-entry: a RETIREMENT, as
// holdsClosingEntry checks it.
func (w *world) holdsRetirementEntry() error {
	return w.holdsClosingEntry(dnsidlog.LogEventRetirement, "")
}

// holdsClosingEntry checks that the agent's verified history is its
// ISSUANCE and then one entry of typ, with the reason when one is given,
// which dnsid-go accepts only when it is signed by the entity key and
// chained to the ISSUANCE, and that the entry's inclusion proof verifies.
func (w *world) holdsClosingEntry(typ dnsidlog.LogEventType, reason string) error {
	if err := w.verifiedHistory(); err != nil {
		return err
	}
	if len(w.events) != 2 || w.events[0].Type != dnsidlog.LogEventIssuance || w.events[1].Type != typ {
		return fmt.Errorf("the stream under %s holds %s for %s, want ISSUANCE then %s", w.tlog.LogPrefix, eventTypes(w.events), w.fqdn, typ)
	}
	if got := w.events[1].Reason; got != reason {
		return fmt.Errorf("the %s entry for %s under %s gives the reason %q, want %q", typ, w.fqdn, w.tlog.LogPrefix, got, reason)
	}
	last := w.history[len(w.history)-1]
	verified, err := w.verifyingPolicy().VerifyProof(w.tlog, last.Entry, last.Proof)
	if err != nil {
		return fmt.Errorf("the %s entry for %s at index %d has an inclusion proof the policy refuses: %w", typ, w.fqdn, last.Index, err)
	}
	if verified.Index != last.Index {
		return fmt.Errorf("the %s entry for %s proves index %d, want %d", typ, w.fqdn, verified.Index, last.Index)
	}
	return nil
}

// streamHoldsNoEntry is the Then of revoke-before-issuance: the stream
// the status names holds nothing for the agent after the refused revoke.
func (w *world) streamHoldsNoEntry(ctx context.Context) error {
	if err := w.readStream(ctx); err != nil {
		return err
	}
	if w.scanErr != nil {
		return fmt.Errorf("the log under %s could not be read for %s: %w", w.tlog.LogPrefix, w.fqdn, w.scanErr)
	}
	if len(w.history) != 0 {
		return fmt.Errorf("the log under %s holds %d entries naming %s, want none", w.tlog.LogPrefix, len(w.history), w.fqdn)
	}
	return nil
}

// streamHoldsOneRevocation is the Then of revoke-replay: the stream
// still verifies and holds one REVOCATION for the agent.
func (w *world) streamHoldsOneRevocation(ctx context.Context) error {
	return w.streamHoldsOne(ctx, dnsidlog.LogEventRevocation)
}

// streamHoldsOneRetirement is the Then of retire-idempotent: the stream
// still verifies and holds one RETIREMENT for the agent.
func (w *world) streamHoldsOneRetirement(ctx context.Context) error {
	return w.streamHoldsOne(ctx, dnsidlog.LogEventRetirement)
}

// streamHoldsOne reads the stream the status names and checks that it
// verifies and holds one entry of typ for the agent.
func (w *world) streamHoldsOne(ctx context.Context, typ dnsidlog.LogEventType) error {
	if err := w.readStream(ctx); err != nil {
		return err
	}
	if err := w.verifiedHistory(); err != nil {
		return err
	}
	n := 0
	for _, e := range w.events {
		if e.Type == typ {
			n++
		}
	}
	if n != 1 || len(w.history) != len(w.events) {
		return fmt.Errorf("the stream under %s holds %s in %d entries for %s, want one %s", w.tlog.LogPrefix, eventTypes(w.events), len(w.history), w.fqdn, typ)
	}
	return nil
}

// verifiedHistory reports why the stream read did not verify, if it
// did not.
func (w *world) verifiedHistory() error {
	if !w.tlogRead {
		return errors.New("the runner has not read the stream: the scenario reads it first")
	}
	if w.scanErr != nil {
		return fmt.Errorf("the stream under %s does not verify for %s: %w", w.tlog.LogPrefix, w.fqdn, w.scanErr)
	}
	return nil
}

// eventTypes names the events' types in order, for messages.
func eventTypes(events []dnsidlog.LogEvent) string {
	if len(events) == 0 {
		return "no entry"
	}
	types := make([]string, len(events))
	for i, e := range events {
		types[i] = string(e.Type)
	}
	return strings.Join(types, ", ")
}
