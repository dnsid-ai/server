package conformance

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
)

// The tlog-write suite's steps: the runner plays the agent asking for its
// ISSUANCE entry and reads the answer the way dnsid-go's client does.

// The reference API's prepare route for an agent.
func issuancePreparePath(fqdn string) string {
	return "/api/v1/agent/" + url.PathEscape(fqdn) + "/tlog/issuance/prepare"
}

// The headers of the log write routes: the key the agent binds one
// signing transaction to, and the log reference a prepared entry is
// bound to.
const (
	idempotencyKeyHeader = "Idempotency-Key"
	logReferenceHeader   = "DNSID-Log-Reference"
)

// idempotencyKey is the key the runner sends with the agent's
// preparation: the operational key's kid, one per agent.
func (w *world) idempotencyKey() (string, error) {
	key := w.agent.keys.JWK()
	if key == nil {
		return "", errors.New("the key provider has no active key")
	}
	kid, ok := key.KeyID()
	if !ok || kid == "" {
		return "", errors.New("the operational key has no kid to use as the Idempotency-Key")
	}
	return kid, nil
}

// prepareIssuance reads the agent's status, for the log reference the
// registry published, then asks the prepare route for the agent's
// ISSUANCE entry under the runner's Idempotency-Key. The sentence may
// end in "again"; the request is the same.
func (w *world) prepareIssuance(ctx context.Context, _ string) error {
	if err := w.readOwnStatus(ctx); err != nil {
		return err
	}
	if err := w.answers(http.StatusOK); err != nil {
		return err
	}
	w.publication, _ = w.body["publication_config"].(map[string]any)
	key, err := w.idempotencyKey()
	if err != nil {
		return err
	}
	w.issuanceKey = key
	path := issuancePreparePath(w.agent.domain)
	status, header, raw, err := TargetFrom(ctx).PostWith(ctx, path, http.Header{idempotencyKeyHeader: {key}}, nil)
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
// reads it and keeps the bytes and the log reference.
func (w *world) answersPreparedEntry(want int) error {
	lr, err := w.preparedEntry(want)
	if err != nil {
		return err
	}
	w.prepared, w.issuanceLR = w.raw, lr
	return nil
}

// answersSamePreparedEntry checks the answer as answersPreparedEntry does
// and that it is byte for byte the entry prepared before, under the same
// log reference.
func (w *world) answersSamePreparedEntry(want int) error {
	before, lrBefore := w.prepared, w.issuanceLR
	if before == nil {
		return errors.New("the runner holds no prepared entry: the scenario asks the registry to prepare one first")
	}
	lr, err := w.preparedEntry(want)
	if err != nil {
		return err
	}
	if lr != lrBefore {
		return fmt.Errorf("%s returned %s %q, want %q as before", w.what, logReferenceHeader, lr, lrBefore)
	}
	if !bytes.Equal(w.raw, before) {
		return fmt.Errorf("%s returned a prepared entry that differs from the one prepared before", w.what)
	}
	return nil
}

// preparedEntry checks the last answer the way dnsid-go's client reads a
// preparation: the status is want, DNSID-Log-Reference is a c2sp-tlog
// reference, the one the status published, and the body parses under it
// as an ISSUANCE for the agent that names the entity, carries the
// registered operational key and the entity's signature, and wants the
// operational countersignature. It returns the log reference.
func (w *world) preparedEntry(want int) (string, error) {
	if err := w.answers(want); err != nil {
		return "", err
	}
	lr := w.header.Get(logReferenceHeader)
	if lr == "" {
		return "", fmt.Errorf("%s returned no %s header", w.what, logReferenceHeader)
	}
	if _, err := c2sptlog.ParseReference(lr); err != nil {
		return "", fmt.Errorf("%s returned %s %q, which is not a c2sp-tlog reference: %w", w.what, logReferenceHeader, lr, err)
	}
	if published, _ := w.publication["log_ref"].(string); published != "" && published != lr {
		return "", fmt.Errorf("%s returned %s %q, want the published publication_config.log_ref %q", w.what, logReferenceHeader, lr, published)
	}
	client, err := c2sptlog.New(lr)
	if err != nil {
		return "", fmt.Errorf("%s returned %s %q that dnsid-go refuses: %w", w.what, logReferenceHeader, lr, err)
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
