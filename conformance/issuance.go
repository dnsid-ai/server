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
	"net/http"
	"net/url"
	"slices"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"

	dnsidcrypto "github.com/dnsid-ai/server/crypto"
)

// The tlog-write suite's steps: the runner plays the agent through its
// ISSUANCE entry, takes it from the registration, parses, countersigns
// and submits it, and reads what the registry answers.

// The reference API's log write routes for an agent.
func issuancePreparePath(fqdn string) string {
	return "/v2/agent/" + url.PathEscape(fqdn) + "/prepare/issuance"
}

func entriesPath(fqdn string) string {
	return "/v2/agent/" + url.PathEscape(fqdn) + "/events"
}

// The events route's submission states. dnsid-go's client names them
// for the earlier contract, so the runner names them here.
const (
	submissionQueued dnsid.SubmissionState = "queued"
	submissionLogged dnsid.SubmissionState = "logged"
)

// submissionResult is the events route's answer. dnsid-go's names the
// final event reference lr, so the runner reads its own.
type submissionResult struct {
	State     dnsid.SubmissionState `json:"state"`
	EntryHash string                `json:"entry_hash"`
	Index     *uint64               `json:"index,omitempty"`
	KeyID     string                `json:"key_id,omitempty"`
	EventRef  string                `json:"event_ref,omitempty"`
}

// registeredAt reads the agent, keeps its record and returns its
// created_at in UTC.
func (w *world) registeredAt(ctx context.Context) (time.Time, error) {
	if err := w.readOwnStatus(ctx); err != nil {
		return time.Time{}, err
	}
	if err := w.answers(http.StatusOK); err != nil {
		return time.Time{}, err
	}
	w.publication, _ = w.body["record"].(map[string]any)
	raw, _ := w.body["created_at"].(string)
	createdAt, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("%s returned created_at %q, which is not an RFC 3339 time: %w", w.what, raw, err)
	}
	return createdAt.UTC(), nil
}

// holdsCarriedEntry is the Given that takes the ISSUANCE entry the
// registration answered, checks it as checkPrepared does and that its
// timestamp is the agent's created_at to the second, and keeps it for the
// countersignature.
func (w *world) holdsCarriedEntry(ctx context.Context) error {
	if w.carriedErr != nil {
		return w.carriedErr
	}
	if w.carried == nil {
		return errors.New("the runner holds no registration: the scenario registers an agent first")
	}
	createdAt, err := w.registeredAt(ctx)
	if err != nil {
		return err
	}
	event, lr, err := w.checkPrepared(registerWhat, w.carried)
	if err != nil {
		return err
	}
	if want := createdAt.Truncate(time.Second); !event.Timestamp.Equal(want) {
		return fmt.Errorf("%s returned an entry timestamped %s, want the registration time %s that the status names as created_at",
			registerWhat, event.Timestamp.UTC().Format(time.RFC3339), want.Format(time.RFC3339))
	}
	w.prepared, w.issuanceLR = w.carried, lr
	return nil
}

// readPrepared reads the prepare route, which answers the entry kept
// since the registration.
func (w *world) readPrepared(ctx context.Context) error {
	path := issuancePreparePath(w.agent.fqdn)
	status, header, raw, err := TargetFrom(ctx).Get(ctx, path)
	return w.sent("GET "+path, status, header, raw, err)
}

// answersSamePreparedEntry checks the prepare route's answer as
// checkPrepared does and that it is byte for byte the entry the
// registration carried.
func (w *world) answersSamePreparedEntry(want int) error {
	before := w.prepared
	if before == nil {
		return errors.New("the runner holds no prepared entry: the scenario takes the one its registration carried first")
	}
	if err := w.answers(want); err != nil {
		return err
	}
	if _, _, err := w.checkPrepared(w.what, w.raw); err != nil {
		return err
	}
	if !bytes.Equal(w.raw, before) {
		return fmt.Errorf("%s returned a prepared entry that differs from the one the registration carried", w.what)
	}
	return nil
}

// checkPrepared checks raw, which what returned, the way dnsid-go's
// client reads a preparation: the entry's lr is a c2sp-tlog reference,
// the one the status published, and the body parses under it as an
// ISSUANCE for the agent that names the entity, carries the registered
// operational key and the entity's signature, and wants the operational
// countersignature. It returns the event and the log reference.
func (w *world) checkPrepared(what string, raw []byte) (dnsidlog.LogEvent, string, error) {
	var envelope struct {
		LR string `json:"lr"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return dnsidlog.LogEvent{}, "", fmt.Errorf("%s returned a body dnsid-go does not accept as a prepared entry: %w", what, err)
	}
	lr := envelope.LR
	if lr == "" {
		return dnsidlog.LogEvent{}, "", fmt.Errorf("%s returned a body dnsid-go does not accept as a prepared entry: it names no lr", what)
	}
	if _, err := c2sptlog.ParseReference(lr); err != nil {
		return dnsidlog.LogEvent{}, "", fmt.Errorf("%s returned an entry naming lr %q, which is not a c2sp-tlog reference: %w", what, lr, err)
	}
	if published, _ := w.publication["lr"].(string); published != "" && published != lr {
		return dnsidlog.LogEvent{}, "", fmt.Errorf("%s returned an entry naming lr %q, want the record.lr %q", what, lr, published)
	}
	client, err := c2sptlog.New(lr)
	if err != nil {
		return dnsidlog.LogEvent{}, "", fmt.Errorf("%s returned an entry naming lr %q that dnsid-go refuses: %w", what, lr, err)
	}
	prepared, err := client.ParsePreparedEvent(raw)
	if err != nil {
		return dnsidlog.LogEvent{}, "", fmt.Errorf("%s returned a body dnsid-go does not accept as a prepared entry: %w", what, err)
	}
	event, err := prepared.Event()
	if err != nil {
		return dnsidlog.LogEvent{}, "", fmt.Errorf("%s returned a prepared entry that is not a lifecycle event: %w", what, err)
	}
	if event.Type != dnsidlog.LogEventIssuance {
		return dnsidlog.LogEvent{}, "", fmt.Errorf("%s returned a %s entry, want ISSUANCE", what, event.Type)
	}
	if event.Domain != w.agent.fqdn {
		return dnsidlog.LogEvent{}, "", fmt.Errorf("%s returned an entry for %q, want the agent %q", what, event.Domain, w.agent.fqdn)
	}
	if event.GovernanceID == "" {
		return dnsidlog.LogEvent{}, "", fmt.Errorf("%s returned an entry that names no governanceId", what)
	}
	if entity, _ := w.publication["gi"].(string); entity != "" && event.GovernanceID != entity {
		return dnsidlog.LogEvent{}, "", fmt.Errorf("%s returned an entry naming governanceId %q, want the published %q", what, event.GovernanceID, entity)
	}
	registered, err := w.agent.thumbprint()
	if err != nil {
		return dnsidlog.LogEvent{}, "", err
	}
	if event.InitialOperationalThumbprint != registered {
		return dnsidlog.LogEvent{}, "", fmt.Errorf("%s returned an entry carrying an operational key with thumbprint %s, want the registered key's %s", what, event.InitialOperationalThumbprint, registered)
	}
	if event.InitialEntitySignature == "" {
		return dnsidlog.LogEvent{}, "", fmt.Errorf("%s returned an entry without the entity's signature", what)
	}
	if event.InitialOperationalSignature != "" {
		return dnsidlog.LogEvent{}, "", fmt.Errorf("%s returned an entry that already carries an operational countersignature", what)
	}
	if !slices.Contains(prepared.RequiredSignatures(), c2sptlog.SignerOperationalCountersignature) {
		return dnsidlog.LogEvent{}, "", fmt.Errorf("%s returned an entry that wants no operational countersignature", what)
	}
	return event, lr, nil
}

// countersign adds the agent's countersignature to the prepared entry
// the way dnsid-go's client does and returns the bytes to submit.
func (w *world) countersign(ctx context.Context) ([]byte, error) {
	return w.countersignWith(ctx, w.agent.keys)
}

// countersignWith is countersign with keys in place of the agent's.
func (w *world) countersignWith(ctx context.Context, keys *dnsid.LocalKeyProvider) ([]byte, error) {
	if w.prepared == nil {
		return nil, errors.New("the runner holds no prepared entry: the scenario takes the one its registration carried first")
	}
	client, err := c2sptlog.New(w.issuanceLR)
	if err != nil {
		return nil, fmt.Errorf("the log reference %q: %w", w.issuanceLR, err)
	}
	prepared, err := client.ParsePreparedEvent(w.prepared)
	if err != nil {
		return nil, fmt.Errorf("parsing the prepared entry: %w", err)
	}
	if prepared, err = client.SignPreparedEvent(ctx, prepared, c2sptlog.SignerOperationalCountersignature, keys); err != nil {
		return nil, fmt.Errorf("countersigning the prepared entry: %w", err)
	}
	entry, err := client.PreparedEntryBytes(ctx, prepared)
	if err != nil {
		return nil, fmt.Errorf("encoding the countersigned entry: %w", err)
	}
	return entry, nil
}

// submit posts entry to the events route.
func (w *world) submit(ctx context.Context, entry []byte) error {
	path := entriesPath(w.agent.fqdn)
	status, header, raw, err := TargetFrom(ctx).Post(ctx, path, entry)
	return w.sent("POST "+path, status, header, raw, err)
}

func (w *world) countersignAndSubmit(ctx context.Context) error {
	entry, err := w.countersign(ctx)
	if err != nil {
		return err
	}
	w.entry = entry
	return w.submit(ctx, entry)
}

// countersignPreviousAndSubmit countersigns the ISSUANCE entry held from
// the registration the agent replaced with that registration's key, and
// submits it for the name.
func (w *world) countersignPreviousAndSubmit(ctx context.Context) error {
	if w.previous == nil {
		return errors.New("no registration replaced an agent: the scenario registers its domain again first")
	}
	entry, err := w.countersignWith(ctx, w.previous.keys)
	if err != nil {
		return err
	}
	return w.submit(ctx, entry)
}

// countersignTamperedAndSubmit countersigns the entry, then moves its
// timestamp back by a second before submitting, so neither signature
// covers the bytes. Back rather than on, so no clock check refuses it first.
func (w *world) countersignTamperedAndSubmit(ctx context.Context) error {
	entry, err := w.countersign(ctx)
	if err != nil {
		return err
	}
	var envelope map[string]any
	if err := json.Unmarshal(entry, &envelope); err != nil {
		return fmt.Errorf("decoding the countersigned entry: %w", err)
	}
	ts, ok := envelope["ts"].(float64)
	if !ok {
		return errors.New("the countersigned entry carries no ts to change")
	}
	envelope["ts"] = int64(ts) - 1
	tampered, err := json.Marshal(envelope)
	if err != nil {
		return fmt.Errorf("encoding the changed entry: %w", err)
	}
	w.entry = tampered
	return w.submit(ctx, tampered)
}

// submitNotAnEntry submits an empty JSON object, which parses as no log
// entry.
func (w *world) submitNotAnEntry(ctx context.Context) error {
	return w.submit(ctx, []byte(`{}`))
}

// submitAgain submits the entry submitted before.
func (w *world) submitAgain(ctx context.Context) error {
	if w.entry == nil {
		return errors.New("the runner holds no submitted entry: the scenario submits one first")
	}
	return w.submit(ctx, w.entry)
}

// submitSelfPrepared builds the agent's ISSUANCE entry itself, timestamped
// at its created_at, from the log reference and entity key its status
// names, countersigns and submits it. Only the entity's signature is
// missing, since the runner has no entity key, so a registry that checks
// it refuses the entry.
func (w *world) submitSelfPrepared(ctx context.Context) error {
	createdAt, err := w.registeredAt(ctx)
	if err != nil {
		return err
	}
	if err := w.fetchEntityKey(ctx); err != nil {
		return err
	}
	entityKey, err := w.entityJWKS(http.StatusOK)
	if err != nil {
		return err
	}
	lr, _ := w.publication["lr"].(string)
	if lr == "" {
		return errors.New("the status route reported no record.lr to prepare an entry for")
	}
	client, err := c2sptlog.New(lr)
	if err != nil {
		return fmt.Errorf("the record.lr %q: %w", lr, err)
	}
	prepared, err := client.PrepareEvent(dnsidlog.LogEvent{
		Type:                        dnsidlog.LogEventIssuance,
		Domain:                      w.agent.fqdn,
		Timestamp:                   createdAt.Truncate(time.Second),
		GovernanceID:                w.entity,
		InitialOperationalPublicKey: w.agent.keys.JWK(),
		InitialEntityPublicKey:      entityKey.Raw(),
	})
	if err != nil {
		return fmt.Errorf("preparing an entry for the agent: %w", err)
	}
	if prepared, err = client.SignPreparedEvent(ctx, prepared, c2sptlog.SignerOperationalCountersignature, w.agent.keys); err != nil {
		return fmt.Errorf("countersigning the entry: %w", err)
	}
	entry, err := prepared.Bytes()
	if err != nil {
		return fmt.Errorf("encoding the entry: %w", err)
	}
	w.entry = entry
	return w.submit(ctx, entry)
}

// answersLogged checks the events route's answer: the status is want,
// the body is a submission result in state logged whose entry_hash is
// the SHA-256 of the bytes submitted, with an index and a final event reference into the stream
// the preparation was bound to at that index. It keeps the result.
func (w *world) answersLogged(want int) error {
	if err := w.answers(want); err != nil {
		return err
	}
	if w.bodyErr != nil {
		return fmt.Errorf("%s body is not the expected JSON: %w", w.what, w.bodyErr)
	}
	var result submissionResult
	if err := json.Unmarshal(w.raw, &result); err != nil {
		return fmt.Errorf("%s returned a body that is not a submission result: %w", w.what, err)
	}
	if result.State != submissionLogged {
		return fmt.Errorf("%s returned state %q, want %q", w.what, result.State, submissionLogged)
	}
	if hash := dnsidcrypto.EntryHash(w.entry); result.EntryHash != hash {
		return fmt.Errorf("%s returned entry_hash %q, want %s, the SHA-256 of the entry submitted", w.what, result.EntryHash, hash)
	}
	if result.Index == nil {
		return fmt.Errorf("%s returned no index", w.what)
	}
	if result.EventRef == "" {
		return fmt.Errorf("%s returned no event_ref", w.what)
	}
	stream, err := c2sptlog.ParseReference(w.issuanceLR)
	if err != nil {
		return fmt.Errorf("the runner holds no stream reference for the entry: %w", err)
	}
	if err := finalRef(w.what, "event_ref", result.EventRef, stream, *result.Index); err != nil {
		return err
	}
	w.submission = &result
	return nil
}

// finalRef checks that value, the field what returned, is the final event
// reference stream@index.
func finalRef(what, field, value string, stream c2sptlog.Reference, index uint64) error {
	ref, at, err := c2sptlog.ParseFinalEventRef(dnsidlog.LogRef(value))
	if err != nil {
		return fmt.Errorf("%s returned %s %q, which is not a final event reference: %w", what, field, value, err)
	}
	if ref.String() != stream.String() || at != index {
		return fmt.Errorf("%s returned %s %q, want %s@%d", what, field, value, stream, index)
	}
	return nil
}

// answersQueued checks the events route's acknowledgement: the status
// is want, the body is a submission result in state queued whose
// entry_hash is the SHA-256 of the bytes submitted, with no index and no
// event_ref yet.
func (w *world) answersQueued(want int) error {
	if err := w.answers(want); err != nil {
		return err
	}
	if w.bodyErr != nil {
		return fmt.Errorf("%s body is not the expected JSON: %w", w.what, w.bodyErr)
	}
	var result submissionResult
	if err := json.Unmarshal(w.raw, &result); err != nil {
		return fmt.Errorf("%s returned a body that is not a submission result: %w", w.what, err)
	}
	if result.State != submissionQueued {
		return fmt.Errorf("%s returned state %q, want %q", w.what, result.State, submissionQueued)
	}
	if hash := dnsidcrypto.EntryHash(w.entry); result.EntryHash != hash {
		return fmt.Errorf("%s returned entry_hash %q, want %s, the SHA-256 of the entry submitted", w.what, result.EntryHash, hash)
	}
	if result.Index != nil || result.EventRef != "" {
		return fmt.Errorf("%s returned an index or an event_ref with state queued", w.what)
	}
	return nil
}

// headWithin bounds readStatusUntilHead, and headPoll is the time
// between its reads.
var (
	headWithin = 10 * time.Second
	headPoll   = 100 * time.Millisecond
)

// readStatusUntilHead reads the agent's status until its chain_head is an
// entry of type typ and its dns is a settled value, keeping the last
// answer for the next step; the registry moves the head before it finishes
// the entry's DNS. A status that does not answer 200 ends it at once.
func (w *world) readStatusUntilHead(ctx context.Context, typ string) error {
	return w.readStatusUntil(ctx, "chain_head.type", typ)
}

// readStatusUntil reads the agent's status as readStatusUntilHead does,
// until the member field of its answer is want.
func (w *world) readStatusUntil(ctx context.Context, field, want string) error {
	deadline := time.Now().Add(headWithin)
	for {
		if err := w.readOwnStatus(ctx); err != nil {
			return err
		}
		if err := w.answers(http.StatusOK); err != nil {
			return err
		}
		got, _ := w.field(field)
		dns, _ := w.field("dns")
		if got == want && (dns == "none" || dns == "published" || dns == "withdrawn") {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s still returned %s %v with dns %v after %s, want %s and dns not pending", w.what, field, got, dns, headWithin, want)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(headPoll):
		}
	}
}

// headIsLastEntry is the Then that the status the poll kept names in
// chain_head the last entry the stream holds for the agent, by type, index
// and final event reference. When the runner last submitted an entry of
// that type it also checks the bytes and keeps the position as the
// logged result a resubmit repeats.
func (w *world) headIsLastEntry(ctx context.Context) error {
	if err := w.answers(http.StatusOK); err != nil {
		return err
	}
	what := w.what
	var status struct {
		Head *struct {
			Type  dnsidlog.LogEventType `json:"type"`
			Index *uint64               `json:"index"`
			Ref   string                `json:"event_ref"`
		} `json:"chain_head"`
	}
	if err := json.Unmarshal(w.raw, &status); err != nil || status.Head == nil || status.Head.Index == nil {
		return fmt.Errorf("%s returned no chain_head with an index", what)
	}
	head := status.Head
	if err := w.readStream(ctx); err != nil {
		return err
	}
	if err := w.verifiedHistory(); err != nil {
		return err
	}
	if len(w.history) == 0 || len(w.history) != len(w.events) {
		return fmt.Errorf("the stream under %s holds %s in %d entries for %s", w.tlog.LogPrefix, eventTypes(w.events), len(w.history), w.fqdn)
	}
	last, event := w.history[len(w.history)-1], w.events[len(w.events)-1]
	if head.Type != event.Type || *head.Index != last.Index {
		return fmt.Errorf("%s returned chain_head %s at index %d, want the stream's last entry, %s at index %d", what, head.Type, *head.Index, event.Type, last.Index)
	}
	if err := finalRef(what, "chain_head.event_ref", head.Ref, w.tlog, last.Index); err != nil {
		return err
	}
	if w.entry == nil || entryType(w.entry) != head.Type {
		return nil
	}
	if !bytes.Equal(last.Entry, w.entry) {
		return fmt.Errorf("the %s at index %d under %s is not the entry the runner submitted", head.Type, last.Index, w.tlog.LogPrefix)
	}
	w.submission = &submissionResult{State: submissionLogged, EntryHash: dnsidcrypto.EntryHash(w.entry), Index: head.Index, EventRef: head.Ref}
	return nil
}

// entryType is the type an entry's envelope names, empty when it names
// none.
func entryType(entry []byte) dnsidlog.LogEventType {
	var typed struct {
		Type dnsidlog.LogEventType `json:"type"`
	}
	_ = json.Unmarshal(entry, &typed)
	return typed.Type
}

// answersSameResult checks the answer as answersLogged does and that it
// reports the same hash, index and reference as the result before.
func (w *world) answersSameResult(want int) error {
	before := w.submission
	if before == nil {
		return errors.New("the runner holds no logged result: the scenario submits the entry first")
	}
	if err := w.answersLogged(want); err != nil {
		return err
	}
	if got := w.submission; got.EntryHash != before.EntryHash || *got.Index != *before.Index || got.EventRef != before.EventRef {
		return fmt.Errorf("%s returned entry_hash %q, index %d and event_ref %q, want %q, %d and %q as before", w.what,
			got.EntryHash, *got.Index, got.EventRef, before.EntryHash, *before.Index, before.EventRef)
	}
	return nil
}

// activated is the Given that takes the agent through its ISSUANCE
// entry: take it from the registration, countersign, submit, then poll
// the status until the ISSUANCE is the chain head and check it against
// the stream, so a scenario starts from an ACTIVE agent.
func (w *world) activated(ctx context.Context) error {
	if err := w.holdsCarriedEntry(ctx); err != nil {
		return err
	}
	if err := w.countersignAndSubmit(ctx); err != nil {
		return err
	}
	if err := w.answersQueued(http.StatusAccepted); err != nil {
		return err
	}
	if err := w.readStatusUntilHead(ctx, string(dnsidlog.LogEventIssuance)); err != nil {
		return err
	}
	return w.headIsLastEntry(ctx)
}

// listsSubmitted is the Then that the status the runner last read lists
// the entry it last submitted, of type typ, in pending_entries with its
// hash, seq and event ID, or names it as chain_head, since the append may
// be done by the time of the read.
func (w *world) listsSubmitted(typ string) error {
	if err := w.answers(http.StatusOK); err != nil {
		return err
	}
	if w.entry == nil {
		return errors.New("the runner submitted no entry: the scenario submits one first")
	}
	var status struct {
		Pending []struct {
			Type      string  `json:"type"`
			Seq       *uint64 `json:"seq"`
			EventID   string  `json:"event_id"`
			EntryHash string  `json:"entry_hash"`
			QueuedAt  string  `json:"queued_at"`
			Attempts  *int    `json:"attempts"`
		} `json:"pending_entries"`
		Head *struct {
			Type      string `json:"type"`
			EntryHash string `json:"entry_hash"`
		} `json:"chain_head"`
	}
	if err := json.Unmarshal(w.raw, &status); err != nil {
		return fmt.Errorf("%s body is not an agent: %w", w.what, err)
	}
	if status.Pending == nil {
		return fmt.Errorf("%s returned no pending_entries", w.what)
	}
	hash := dnsidcrypto.EntryHash(w.entry)
	if h := status.Head; h != nil && h.Type == typ && h.EntryHash == hash {
		return nil
	}
	for _, e := range status.Pending {
		if e.Type != typ || e.EntryHash != hash {
			continue
		}
		if e.Seq == nil || e.EventID == "" || e.QueuedAt == "" || e.Attempts == nil {
			return fmt.Errorf("%s lists the %s without seq, event_id, queued_at or attempts", w.what, typ)
		}
		return nil
	}
	return fmt.Errorf("%s lists no %s with entry_hash %s in pending_entries, nor as chain_head", w.what, typ, hash)
}

// headNamesHash is the Then that the status the runner last read names in
// chain_head.entry_hash the hash of the entry it last submitted.
func (w *world) headNamesHash() error {
	if w.entry == nil {
		return errors.New("the runner submitted no entry: the scenario submits one first")
	}
	return w.expect("chain_head.entry_hash", dnsidcrypto.EntryHash(w.entry))
}
