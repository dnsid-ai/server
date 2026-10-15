package scenarios

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"

	"github.com/dnsid-ai/server/conformance"
)

// The agent's side of the transparency log, as dnsid-go's client does
// it. The agent asks the registry to prepare an entry, parses it against
// the stream the record names, signs it with the operational key and
// submits the exact bytes. Also a relying party's side, reading the
// stream back out of the tiled log by walking the entry bundles the way
// log-tiles does.

// logReferenceHeader is where a prepare route says which stream the
// entry belongs to; dnsid-go refuses an entry whose header names another.
const logReferenceHeader = "DNSID-Log-Reference"

// Submission states as dnsid-go names them.
const (
	submissionAccepted = string(dnsid.SubmissionStateAccepted)
	submissionRejected = string(dnsid.SubmissionStateRejected)
)

// submissionResult is the scenarios' view of the answer to a submitted
// entry.
type submissionResult struct {
	State     string  `json:"state"`
	EntryHash string  `json:"entry_hash"`
	Index     *uint64 `json:"index"`
	KeyID     string  `json:"key_id"`
	LogRef    string  `json:"lr"`
	ErrorCode string  `json:"error_code"`
}

// requestBytes sends one API request with a raw body and returns the
// status, the headers and the raw body of a 2xx answer. Any other answer
// is an *apiError, as with requestJSON. The idempotency key the tlog
// routes require is sent when given.
func requestBytes(ctx context.Context, t *conformance.Target, method, path string, body []byte, idempotencyKey string) (int, http.Header, []byte, error) {
	if t.BaseURL == "" {
		return 0, nil, nil, conformance.Preconditionf(conformance.CodeMissingBaseURL, "the scenario needs --base-url")
	}
	u := strings.TrimRight(t.BaseURL, "/") + "/" + strings.TrimLeft(path, "/")
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(body))
	if err != nil {
		return 0, nil, nil, fmt.Errorf("building %s %s: %w", method, path, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if idempotencyKey != "" {
		req.Header.Set("Idempotency-Key", idempotencyKey)
	}
	resp, err := t.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, resp.Header, nil, fmt.Errorf("reading %s %s body: %w", method, path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		apiErr := &apiError{Status: resp.StatusCode}
		_ = json.Unmarshal(raw, apiErr)
		return resp.StatusCode, resp.Header, raw, apiErr
	}
	return resp.StatusCode, resp.Header, raw, nil
}

// logRef reads the stream the registry says the agent's record names,
// from publication_config.log_ref, parsed as a c2sp-tlog reference.
func (a *agent) logRef(ctx context.Context, t *conformance.Target) (c2sptlog.Reference, error) {
	detail, err := a.status(ctx, t)
	if err != nil {
		return c2sptlog.Reference{}, err
	}
	ref, err := c2sptlog.ParseReference(detail.PublicationConfig.LogRef)
	if err != nil {
		return c2sptlog.Reference{}, fmt.Errorf("GET %s: publication_config.log_ref %q: %w", a.statusPath(), detail.PublicationConfig.LogRef, err)
	}
	return ref, nil
}

// tlogClient is dnsid-go's c2sp-tlog client bound to the agent's stream,
// which parses, validates and signs prepared entries.
func (a *agent) tlogClient(ctx context.Context, t *conformance.Target) (*c2sptlog.Client, error) {
	ref, err := a.logRef(ctx, t)
	if err != nil {
		return nil, err
	}
	client, err := c2sptlog.New(ref.String())
	if err != nil {
		return nil, fmt.Errorf("dnsid-go refuses the log reference %q: %w", ref, err)
	}
	return client, nil
}

// prepare posts one of the prepare routes and returns the entry the
// registry prepared, parsed by dnsid-go against the agent's stream, and
// its raw bytes. The lr header must name the agent's stream.
func (a *agent) prepare(ctx context.Context, t *conformance.Target, suffix string, body []byte) (*c2sptlog.PreparedEvent, []byte, error) {
	client, err := a.tlogClient(ctx, t)
	if err != nil {
		return nil, nil, err
	}
	path := a.path(suffix)
	status, header, raw, err := requestBytes(ctx, t, http.MethodPost, path, body, "conformance-"+a.name+suffix)
	if err != nil {
		return nil, nil, fmt.Errorf("POST %s: %w", path, err)
	}
	if status != http.StatusOK {
		return nil, nil, fmt.Errorf("POST %s returned %d, want 200", path, status)
	}
	ref, _ := a.logRef(ctx, t)
	if got := header.Get(logReferenceHeader); got != ref.String() {
		return nil, nil, fmt.Errorf("POST %s: %s = %q, want the agent's log_ref %q", path, logReferenceHeader, got, ref)
	}
	prepared, err := client.ParsePreparedEvent(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("POST %s: dnsid-go refuses the prepared entry for the agent's stream: %w", path, err)
	}
	return prepared, raw, nil
}

// prepareIssuance asks for the agent's ISSUANCE entry and checks it is
// the bilateral binding of this agent. That is an ISSUANCE for its name
// and entity, its own key as ku, the entity's signature in place and no
// countersignature yet.
func (a *agent) prepareIssuance(ctx context.Context, t *conformance.Target) (*c2sptlog.PreparedEvent, error) {
	prepared, _, err := a.prepare(ctx, t, "/tlog/issuance/prepare", nil)
	if err != nil {
		return nil, err
	}
	event, err := prepared.Event()
	if err != nil {
		return nil, err
	}
	detail, err := a.status(ctx, t)
	if err != nil {
		return nil, err
	}
	kid, _ := a.keys.JWK().KeyID()
	kuKid, _ := event.InitialOperationalPublicKey.KeyID()
	switch {
	case event.Type != dnsidlog.LogEventIssuance:
		return nil, fmt.Errorf("the prepared entry is a %s, want ISSUANCE", event.Type)
	case event.Domain != a.domain:
		return nil, fmt.Errorf("the prepared ISSUANCE is for %q, want %q", event.Domain, a.domain)
	case event.GovernanceID != detail.PublicationConfig.GovernanceID:
		return nil, fmt.Errorf("the prepared ISSUANCE names gi %q, want the registry's governance_id %q", event.GovernanceID, detail.PublicationConfig.GovernanceID)
	case kuKid != kid:
		return nil, fmt.Errorf("the prepared ISSUANCE carries ku %q, want the agent's key %q", kuKid, kid)
	case event.InitialEntityKid == "" || event.InitialEntitySignature == "":
		return nil, errors.New("the prepared ISSUANCE carries no entity signature")
	case event.InitialOperationalSignature != "":
		return nil, errors.New("the prepared ISSUANCE already carries an operational countersignature; that is the agent's to make")
	}
	return prepared, nil
}

// signEntry adds the agent's signature in the given role through
// dnsid-go, which verifies the signatures already present, and returns
// the exact bytes to submit.
func (a *agent) signEntry(ctx context.Context, t *conformance.Target, prepared *c2sptlog.PreparedEvent, roles ...c2sptlog.SignerRole) ([]byte, error) {
	client, err := a.tlogClient(ctx, t)
	if err != nil {
		return nil, err
	}
	for _, role := range roles {
		if prepared, err = client.SignPreparedEvent(ctx, prepared, role, a.keys); err != nil {
			return nil, fmt.Errorf("signing the prepared entry as %s: %w", role, err)
		}
	}
	entry, err := client.PreparedEntryBytes(ctx, prepared)
	if err != nil {
		return nil, fmt.Errorf("dnsid-go refuses the signed entry: %w", err)
	}
	return entry, nil
}

// submit posts the entry's exact bytes and returns the result, whatever
// its state; a non-2xx answer is an *apiError.
func (a *agent) submit(ctx context.Context, t *conformance.Target, entry []byte) (*submissionResult, error) {
	path := a.path("/tlog/events")
	status, _, raw, err := requestBytes(ctx, t, http.MethodPost, path, entry, "conformance-"+a.name+"-"+entryHash(entry)[:8])
	if err != nil {
		return nil, fmt.Errorf("POST %s: %w", path, err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("POST %s returned %d, want 200", path, status)
	}
	var result submissionResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, fmt.Errorf("POST %s: body is not a submission result: %w", path, err)
	}
	return &result, nil
}

// expectAccepted checks a submission result the way dnsid-go does: the
// state accepted, the hash of the exact bytes, an index, and a final
// event reference naming the agent's stream at that index.
func (a *agent) expectAccepted(ctx context.Context, t *conformance.Target, result *submissionResult, entry []byte) error {
	ref, err := a.logRef(ctx, t)
	if err != nil {
		return err
	}
	switch {
	case result.State != submissionAccepted:
		return fmt.Errorf("submission state = %q (error_code %q), want %s", result.State, result.ErrorCode, submissionAccepted)
	case result.EntryHash != entryHash(entry):
		return fmt.Errorf("submission entry_hash = %q, want the SHA-256 of the submitted bytes %q", result.EntryHash, entryHash(entry))
	case result.Index == nil:
		return errors.New("an accepted submission names no index")
	case result.LogRef != string(ref.FinalEventRef(*result.Index)):
		return fmt.Errorf("submission lr = %q, want %q", result.LogRef, ref.FinalEventRef(*result.Index))
	}
	return nil
}

// logIssuance does the whole agent half of the ISSUANCE: prepare,
// countersign, submit, and check the entry was accepted. It is what a
// scenario that needs a logged agent, and the spec suite's hand-over,
// call after the challenge.
func (a *agent) logIssuance(ctx context.Context, t *conformance.Target) (*submissionResult, []byte, error) {
	prepared, err := a.prepareIssuance(ctx, t)
	if err != nil {
		return nil, nil, err
	}
	entry, err := a.signEntry(ctx, t, prepared, c2sptlog.SignerOperationalCountersignature)
	if err != nil {
		return nil, nil, err
	}
	result, err := a.submit(ctx, t, entry)
	if err != nil {
		return nil, nil, err
	}
	if err := a.expectAccepted(ctx, t, result, entry); err != nil {
		return nil, nil, err
	}
	return result, entry, nil
}

// entryHash is the hex SHA-256 of an entry, as a submission result
// reports it.
func entryHash(entry []byte) string {
	return fmt.Sprintf("%x", leafHashInput(entry))
}

// logEntries reads every entry of the log at prefix, the way log-tiles
// does: the checkpoint for the size, then each entry bundle. The
// checkpoint is not verified here; log-checkpoint does that.
func logEntries(ctx context.Context, t *conformance.Target, prefix string) ([][]byte, error) {
	resp, err := getLogResource(ctx, t, prefix+logCheckpointPath, http.StatusOK, checkpointMediaType)
	if err != nil {
		return nil, err
	}
	text, err := unsignedCheckpointText(resp.Body)
	if err != nil {
		return nil, err
	}
	body, err := parseCheckpointBody(text)
	if err != nil {
		return nil, err
	}
	var entries [][]byte
	for _, a := range tiles(body.Size) {
		u := prefix + logEntriesPrefix + a.path()
		resp, err := getLogResource(ctx, t, u, http.StatusOK, tileMediaType)
		if err != nil {
			return nil, err
		}
		bundle, err := parseEntryBundle(resp.Body)
		if err != nil {
			return nil, fmt.Errorf("GET %s: %w", u, err)
		}
		if uint64(len(bundle)) < a.Width {
			return nil, fmt.Errorf("GET %s holds %d entries, want %d", u, len(bundle), a.Width)
		}
		entries = append(entries, bundle[:a.Width]...)
	}
	return entries, nil
}

// streamEntry is one entry of a stream with its index in the log.
type streamEntry struct {
	Index uint64
	Entry []byte
}

// streamEntries reads the log the reference names and keeps the entries
// of its stream, in log order, by the stream_id each entry carries. An
// entry that is not a JSON object is not of any stream.
func streamEntries(ctx context.Context, t *conformance.Target, ref c2sptlog.Reference) ([]streamEntry, error) {
	prefix := strings.TrimRight(ref.LogPrefix, "/")
	if t.LogURL != "" {
		prefix = strings.TrimRight(t.LogURL, "/")
	}
	entries, err := logEntries(ctx, t, prefix)
	if err != nil {
		return nil, err
	}
	var out []streamEntry
	for i, entry := range entries {
		var head struct {
			StreamID string `json:"stream_id"`
		}
		if json.Unmarshal(entry, &head) == nil && head.StreamID == ref.StreamID {
			out = append(out, streamEntry{Index: uint64(i), Entry: entry})
		}
	}
	return out, nil
}

// streamEvent parses one entry of the stream through dnsid-go: it must be
// a canonical lifecycle entry for the reference, with a complete signature
// set, of the wanted type and for the agent.
func streamEvent(ref c2sptlog.Reference, se streamEntry, domain string, want dnsidlog.LogEventType) (dnsidlog.LogEvent, error) {
	client, err := c2sptlog.New(ref.String())
	if err != nil {
		return dnsidlog.LogEvent{}, err
	}
	if _, err := client.ParsePreparedEvent(se.Entry); err != nil {
		return dnsidlog.LogEvent{}, fmt.Errorf("entry %d is not a lifecycle entry for stream %s: %w", se.Index, ref.StreamID, err)
	}
	event, err := c2sptlog.LogEventFromEntry(se.Entry)
	if err != nil {
		return dnsidlog.LogEvent{}, fmt.Errorf("entry %d: %w", se.Index, err)
	}
	switch {
	case event.Type != want:
		return event, fmt.Errorf("entry %d is a %s, want %s", se.Index, event.Type, want)
	case event.Domain != domain:
		return event, fmt.Errorf("entry %d is for %q, want %q", se.Index, event.Domain, domain)
	}
	return event, nil
}

// verifyingClient is dnsid-go's c2sp-tlog client over the live log, the
// one its verifier uses when it follows lr. The policy the log serves
// names the log key. The SDK scans the tiled log at the reference's
// prefix and verifies the checkpoint, every entry's inclusion, signatures
// and stream chain. It is also what the SDK signs a rotation with, since
// the signer reads the stream's current key from the log first. The
// runner's own HTTP transport is used so a private CA it trusts is
// trusted here too.
func verifyingClient(ctx context.Context, t *conformance.Target, ref c2sptlog.Reference) (*c2sptlog.Client, error) {
	policyURL := strings.TrimRight(ref.LogPrefix, "/") + logPolicyPath
	resp, err := t.GetURL(ctx, policyURL)
	if err != nil {
		return nil, err
	}
	if resp.Status != http.StatusOK {
		return nil, conformance.Preconditionf(CodeLogPolicyUnavailable, "GET %s returned %d; dnsid-go cannot verify the stream without the log's policy", policyURL, resp.Status)
	}
	policy, err := c2sptlog.ParsePolicy(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", policyURL, err)
	}
	transport := http.DefaultTransport
	if t.HTTPClient != nil && t.HTTPClient.Transport != nil {
		transport = t.HTTPClient.Transport
	}
	source, err := c2sptlog.NewScanSource(policy, c2sptlog.ScanSourceConfig{Transport: transport})
	if err != nil {
		return nil, err
	}
	return c2sptlog.New(ref.String(), c2sptlog.WithSource(source), c2sptlog.WithPolicy(policy))
}

// verifiedHistory rebuilds the agent's stream the way dnsid-go's verifier
// does and returns the lifecycle events in order. An entry the SDK cannot
// verify is absent from the result.
func verifiedHistory(ctx context.Context, t *conformance.Target, ref c2sptlog.Reference, domain string) ([]dnsidlog.LogEvent, error) {
	client, err := verifyingClient(ctx, t, ref)
	if err != nil {
		return nil, err
	}
	events, err := client.RebuildHistory(ctx, domain)
	if err != nil {
		return nil, fmt.Errorf("dnsid-go cannot rebuild the stream %s from the log at %s: %w", ref.StreamID, ref.LogPrefix, err)
	}
	return events, nil
}

// expectEnded checks that the agent's stream ends with the registry's
// entry for the transition. The raw stream read out of the entry bundles
// has exactly n entries. The last is a canonical entry of the type for
// the agent with the reason, signed by the entity key. dnsid-go's
// verifier accepts it as the last event of the stream.
func (a *agent) expectEnded(ctx context.Context, t *conformance.Target, n int, want dnsidlog.LogEventType, reason string) error {
	ref, err := a.logRef(ctx, t)
	if err != nil {
		return err
	}
	entries, err := streamEntries(ctx, t, ref)
	if err != nil {
		return err
	}
	if len(entries) != n {
		return fmt.Errorf("the log holds %d entries of stream %s, want %d: the ISSUANCE and the %s", len(entries), ref.StreamID, n, want)
	}
	last := entries[len(entries)-1]
	event, err := streamEvent(ref, last, a.domain, want)
	if err != nil {
		return err
	}
	switch {
	case event.Reason != reason:
		return fmt.Errorf("entry %d carries reason %q, want %q", last.Index, event.Reason, reason)
	case event.InitialEntityKid == "" || event.InitialEntitySignature == "":
		return fmt.Errorf("entry %d carries no entity signature; the registry signs a %s with the entity key", last.Index, want)
	}
	history, err := verifiedHistory(ctx, t, ref, a.domain)
	if err != nil {
		return err
	}
	if len(history) == 0 || history[len(history)-1].Type != want {
		return fmt.Errorf("dnsid-go's verified history of %s ends with %d events and no %s: the entry does not verify or does not chain to the ISSUANCE", a.domain, len(history), want)
	}
	return nil
}
