package conformance

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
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
)

// The tlog-write suite's steps: the runner plays the agent through its
// ISSUANCE entry the way dnsid-go's client does, prepare, parse,
// countersign, submit, and reads what the registry answers.

// The reference API's log write routes for an agent.
func issuancePreparePath(fqdn string) string {
	return "/api/v1/agent/" + url.PathEscape(fqdn) + "/tlog/issuance/prepare"
}

func eventsPath(fqdn string) string {
	return "/api/v1/agent/" + url.PathEscape(fqdn) + "/tlog/events"
}

// prepareIssuance reads the agent's status, for the log reference the
// registry published, then asks the prepare route for the agent's
// ISSUANCE entry. The sentence may end in "again"; the request is the
// same.
func (w *world) prepareIssuance(ctx context.Context, _ string) error {
	if err := w.readOwnStatus(ctx); err != nil {
		return err
	}
	if err := w.answers(http.StatusOK); err != nil {
		return err
	}
	w.publication, _ = w.body["publication_config"].(map[string]any)
	path := issuancePreparePath(w.agent.domain)
	status, header, raw, err := TargetFrom(ctx).Post(ctx, path, nil)
	return w.sent("POST "+path, status, header, raw, err)
}

// hasPrepared is the Given that asks for the entry and keeps it.
func (w *world) hasPrepared(ctx context.Context) error {
	if err := w.prepareIssuance(ctx, ""); err != nil {
		return err
	}
	return w.answersPreparedEntry(http.StatusCreated)
}

// answersPreparedEntry checks the prepare route's answer as preparedEntry
// reads it and keeps the bytes and the log reference for the
// countersignature.
func (w *world) answersPreparedEntry(want int) error {
	lr, err := w.preparedEntry(want)
	if err != nil {
		return err
	}
	w.prepared, w.issuanceLR = w.raw, lr
	return nil
}

// answersSamePreparedEntry checks the answer as answersPreparedEntry does
// and that it is byte for byte the entry prepared before.
func (w *world) answersSamePreparedEntry(want int) error {
	before := w.prepared
	if before == nil {
		return errors.New("the runner holds no prepared entry: the scenario asks the registry to prepare one first")
	}
	if _, err := w.preparedEntry(want); err != nil {
		return err
	}
	if !bytes.Equal(w.raw, before) {
		return fmt.Errorf("%s returned a prepared entry that differs from the one prepared before", w.what)
	}
	return nil
}

// preparedEntry checks the last answer the way dnsid-go's client reads a
// preparation: the status is want, the entry's lr is a c2sp-tlog
// reference, the one the status published, and the body parses under it
// as an ISSUANCE for the agent that names the entity, carries the
// registered operational key and the entity's signature, and wants the
// operational countersignature. It returns the log reference.
func (w *world) preparedEntry(want int) (string, error) {
	if err := w.answers(want); err != nil {
		return "", err
	}
	var envelope struct {
		LR string `json:"lr"`
	}
	if err := json.Unmarshal(w.raw, &envelope); err != nil {
		return "", fmt.Errorf("%s returned a body dnsid-go does not accept as a prepared entry: %w", w.what, err)
	}
	lr := envelope.LR
	if lr == "" {
		return "", fmt.Errorf("%s returned a body dnsid-go does not accept as a prepared entry: it names no lr", w.what)
	}
	if _, err := c2sptlog.ParseReference(lr); err != nil {
		return "", fmt.Errorf("%s returned an entry naming lr %q, which is not a c2sp-tlog reference: %w", w.what, lr, err)
	}
	if published, _ := w.publication["log_ref"].(string); published != "" && published != lr {
		return "", fmt.Errorf("%s returned an entry naming lr %q, want the published publication_config.log_ref %q", w.what, lr, published)
	}
	client, err := c2sptlog.New(lr)
	if err != nil {
		return "", fmt.Errorf("%s returned an entry naming lr %q that dnsid-go refuses: %w", w.what, lr, err)
	}
	prepared, err := client.ParsePreparedEvent(w.raw)
	if err != nil {
		return "", fmt.Errorf("%s returned a body dnsid-go does not accept as a prepared entry: %w", w.what, err)
	}
	event, err := prepared.Event()
	if err != nil {
		return "", fmt.Errorf("%s returned a prepared entry that is not a lifecycle event: %w", w.what, err)
	}
	if event.Type != dnsidlog.LogEventIssuance {
		return "", fmt.Errorf("%s returned a %s entry, want ISSUANCE", w.what, event.Type)
	}
	if event.Domain != w.agent.domain {
		return "", fmt.Errorf("%s returned an entry for %q, want the agent %q", w.what, event.Domain, w.agent.domain)
	}
	if event.GovernanceID == "" {
		return "", fmt.Errorf("%s returned an entry that names no governanceId", w.what)
	}
	if entity, _ := w.publication["governance_id"].(string); entity != "" && event.GovernanceID != entity {
		return "", fmt.Errorf("%s returned an entry naming governanceId %q, want the published %q", w.what, event.GovernanceID, entity)
	}
	registered, err := w.agent.thumbprint()
	if err != nil {
		return "", err
	}
	if event.InitialOperationalThumbprint != registered {
		return "", fmt.Errorf("%s returned an entry carrying an operational key with thumbprint %s, want the registered key's %s", w.what, event.InitialOperationalThumbprint, registered)
	}
	if event.InitialEntitySignature == "" {
		return "", fmt.Errorf("%s returned an entry without the entity's signature", w.what)
	}
	if event.InitialOperationalSignature != "" {
		return "", fmt.Errorf("%s returned an entry that already carries an operational countersignature", w.what)
	}
	if !slices.Contains(prepared.RequiredSignatures(), c2sptlog.SignerOperationalCountersignature) {
		return "", fmt.Errorf("%s returned an entry that wants no operational countersignature", w.what)
	}
	return lr, nil
}

// countersign adds the agent's countersignature to the prepared entry
// the way dnsid-go's client does and returns the bytes to submit.
func (w *world) countersign(ctx context.Context) ([]byte, error) {
	if w.prepared == nil {
		return nil, errors.New("the runner holds no prepared entry: the scenario asks the registry to prepare one first")
	}
	client, err := c2sptlog.New(w.issuanceLR)
	if err != nil {
		return nil, fmt.Errorf("the log reference %q: %w", w.issuanceLR, err)
	}
	prepared, err := client.ParsePreparedEvent(w.prepared)
	if err != nil {
		return nil, fmt.Errorf("parsing the prepared entry: %w", err)
	}
	if prepared, err = client.SignPreparedEvent(ctx, prepared, c2sptlog.SignerOperationalCountersignature, w.agent.keys); err != nil {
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
	path := eventsPath(w.agent.domain)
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

// countersignTamperedAndSubmit countersigns the entry, then moves its
// timestamp on by a second before submitting, so the bytes differ from
// the preparation under both signatures.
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
	envelope["ts"] = int64(ts) + 1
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

// submitSelfPrepared builds the agent's ISSUANCE entry itself, from the
// log reference and the entity key its status names, countersigns it
// and submits it, as an agent that skipped the prepare route would. The
// entity's signature is missing, since the runner has no entity key, so
// a registry that compared it with a preparation would refuse it too.
func (w *world) submitSelfPrepared(ctx context.Context) error {
	if err := w.fetchEntityKey(ctx); err != nil {
		return err
	}
	entityKey, err := w.entityJWKS(http.StatusOK)
	if err != nil {
		return err
	}
	lr, _ := w.publication["log_ref"].(string)
	if lr == "" {
		return errors.New("the status published no publication_config.log_ref to prepare an entry for")
	}
	client, err := c2sptlog.New(lr)
	if err != nil {
		return fmt.Errorf("the published log_ref %q: %w", lr, err)
	}
	prepared, err := client.PrepareEvent(dnsidlog.LogEvent{
		Type:                        dnsidlog.LogEventIssuance,
		Domain:                      w.agent.domain,
		Timestamp:                   time.Now().UTC().Truncate(time.Second),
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

// answersAccepted checks the events route's answer the way dnsid-go's
// client reads it: the status is want, the body is a submission result
// in state accepted whose entry_hash is the SHA-256 of the bytes
// submitted, with an index and a final event reference into the stream
// the preparation was bound to at that index. It keeps the result.
func (w *world) answersAccepted(want int) error {
	if err := w.answers(want); err != nil {
		return err
	}
	if w.bodyErr != nil {
		return fmt.Errorf("%s body is not the expected JSON: %w", w.what, w.bodyErr)
	}
	var result dnsid.SubmissionResult
	if err := json.Unmarshal(w.raw, &result); err != nil {
		return fmt.Errorf("%s returned a body that is not a submission result: %w", w.what, err)
	}
	if result.State != dnsid.SubmissionStateAccepted {
		return fmt.Errorf("%s returned state %q, want %q", w.what, result.State, dnsid.SubmissionStateAccepted)
	}
	sum := sha256.Sum256(w.entry)
	if hash := hex.EncodeToString(sum[:]); result.EntryHash != hash {
		return fmt.Errorf("%s returned entry_hash %q, want %s, the SHA-256 of the entry submitted", w.what, result.EntryHash, hash)
	}
	if result.Index == nil {
		return fmt.Errorf("%s returned no index", w.what)
	}
	if result.LogRef == "" {
		return fmt.Errorf("%s returned no lr", w.what)
	}
	ref, index, err := c2sptlog.ParseFinalEventRef(dnsidlog.LogRef(result.LogRef))
	if err != nil {
		return fmt.Errorf("%s returned lr %q, which is not a final event reference: %w", w.what, result.LogRef, err)
	}
	if want, err := c2sptlog.ParseReference(w.issuanceLR); err == nil && ref != want {
		return fmt.Errorf("%s returned lr %q, want a reference into the stream %q", w.what, result.LogRef, w.issuanceLR)
	}
	if index != *result.Index {
		return fmt.Errorf("%s returned lr %q at index %d and index %d", w.what, result.LogRef, index, *result.Index)
	}
	w.submission = &result
	return nil
}

// answersSubmitting checks the events route's acknowledgement the way
// dnsid-go's client reads it: the status is want, the body is a
// submission result in state submitting whose entry_hash is the SHA-256
// of the bytes submitted, with no index and no lr yet.
func (w *world) answersSubmitting(want int) error {
	if err := w.answers(want); err != nil {
		return err
	}
	if w.bodyErr != nil {
		return fmt.Errorf("%s body is not the expected JSON: %w", w.what, w.bodyErr)
	}
	var result dnsid.SubmissionResult
	if err := json.Unmarshal(w.raw, &result); err != nil {
		return fmt.Errorf("%s returned a body that is not a submission result: %w", w.what, err)
	}
	if result.State != dnsid.SubmissionStateSubmitting {
		return fmt.Errorf("%s returned state %q, want %q", w.what, result.State, dnsid.SubmissionStateSubmitting)
	}
	sum := sha256.Sum256(w.entry)
	if hash := hex.EncodeToString(sum[:]); result.EntryHash != hash {
		return fmt.Errorf("%s returned entry_hash %q, want %s, the SHA-256 of the entry submitted", w.what, result.EntryHash, hash)
	}
	if result.Index != nil || result.LogRef != "" {
		return fmt.Errorf("%s returned an index or an lr with state submitting", w.what)
	}
	return nil
}

// acceptedWithin bounds readStatusUntilAccepted, and acceptedPoll is the
// time between its reads.
var (
	acceptedWithin = 10 * time.Second
	acceptedPoll   = 100 * time.Millisecond
)

// readStatusUntilAccepted reads the agent's status until its
// chain_record_status is accepted, keeping the last answer for the next
// step. A status that does not answer 200 ends it at once.
func (w *world) readStatusUntilAccepted(ctx context.Context) error {
	deadline := time.Now().Add(acceptedWithin)
	for {
		if err := w.readOwnStatus(ctx); err != nil {
			return err
		}
		if err := w.answers(http.StatusOK); err != nil {
			return err
		}
		got, _ := w.field("chain_record_status")
		if got == "accepted" {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s still returned chain_record_status %v after %s, want accepted", w.what, got, acceptedWithin)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(acceptedPoll):
		}
	}
}

// answersSameResult checks the answer as answersAccepted does and that it
// reports the same hash, index and reference as the result before.
func (w *world) answersSameResult(want int) error {
	before := w.submission
	if before == nil {
		return errors.New("the runner holds no accepted result: the scenario submits the entry first")
	}
	if err := w.answersAccepted(want); err != nil {
		return err
	}
	if got := w.submission; got.EntryHash != before.EntryHash || *got.Index != *before.Index || got.LogRef != before.LogRef {
		return fmt.Errorf("%s returned entry_hash %q, index %d and lr %q, want %q, %d and %q as before", w.what,
			got.EntryHash, *got.Index, got.LogRef, before.EntryHash, *before.Index, before.LogRef)
	}
	return nil
}

// activated is the Given that takes the agent through its ISSUANCE
// entry: prepare, countersign, submit, poll the status until the entry is
// accepted and submit again for the index, each answer checked, so a
// scenario starts from an ACTIVE agent.
func (w *world) activated(ctx context.Context) error {
	if err := w.hasPrepared(ctx); err != nil {
		return err
	}
	if err := w.countersignAndSubmit(ctx); err != nil {
		return err
	}
	if err := w.answersSubmitting(http.StatusAccepted); err != nil {
		return err
	}
	if err := w.readStatusUntilAccepted(ctx); err != nil {
		return err
	}
	if err := w.submitAgain(ctx); err != nil {
		return err
	}
	return w.answersAccepted(http.StatusOK)
}
