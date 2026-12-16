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
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"mime"
	"net/http"
	"net/url"
	"path"
	"reflect"
	"strings"
	"time"

	"github.com/cucumber/godog"
	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
)

// world is the state one scenario's steps share: the agent being played,
// the last request sent and what the target answered to it.
type world struct {
	agent *agent
	// previous is the agent a registration of the same name replaced.
	previous *agent
	// record is the agent's _dnsid record, parsed, and fqdn the name it
	// was resolved for, when the spec suite's Background holds one.
	record *dnsid.TXTRecord
	fqdn   string
	// operational is the RFC 7638 thumbprint of the agent's operational
	// key: the key the runner holds, or the one the ku document served
	// when it holds none, which the entity key must differ from.
	operational string
	// entity is the record.gi the status route reported, the host the
	// entity key document must be on or under, and publication the whole
	// record, which the published record's tags must match.
	entity      string
	publication map[string]any
	// apexZone is the zone the runner was told with --apex-zone,
	// normalised, which the apex scenario registers as an agent.
	apexZone string
	// tlog is the log the record's lr names, policy its policy document as
	// dnsid-go parsed it and checkpoint the checkpoint as fetched. After
	// readTLogTiles, tlogRead is set, tlogSize is the checkpoint's size, and
	// tlogEntries holds the entries the scan proved or scanErr says why it
	// could not; after readTLogHistory, history holds the agent's entries
	// with their proofs instead, and entityThumbprint the ek document's
	// key beside operational.
	tlog             c2sptlog.Reference
	policy           *c2sptlog.Policy
	checkpoint       []byte
	tlogRead         bool
	tlogSize         uint64
	tlogEntries      [][]byte
	history          []c2sptlog.ProvenEntry
	entityThumbprint string
	scanErr          error
	// issuanceLR is the log reference the agent's ISSUANCE entry names,
	// prepared the entry as prepared, entry the countersigned entry as
	// last submitted, and submission the result once accepted.
	issuanceLR string
	prepared   []byte
	// carried is the ISSUANCE entry the last registration answered, or
	// carriedErr why it carried none the runner can read.
	carried    []byte
	carriedErr error
	entry      []byte
	submission *submissionResult
	// newKeys holds the key the agent rotates to, and rotation the
	// KEY_ROTATION entry the registry last prepared; secondKeys and
	// secondRotation are a second rotation prepared from the same head.
	newKeys        *dnsid.LocalKeyProvider
	rotation       []byte
	secondKeys     *dnsid.LocalKeyProvider
	secondRotation []byte
	// managed is the rotation dnsid-go last persisted.
	managed *c2sptlog.ManagedKeyRotationState
	// pageIDs is the names of the last page checked, next its next_token,
	// and listQuery the query and limit the list is being read with.
	pageIDs   []string
	next      string
	listQuery url.Values
	// lifecycle is the body of the revoke, cancel or retire a Given made, and
	// events the agent's history as dnsid-go verified it in its stream.
	lifecycle map[string]any
	events    []dnsidlog.LogEvent
	// what names the last request, for messages: "GET /health".
	what   string
	status int
	header http.Header
	// raw is the last answer's body as it came and body is the same
	// decoded, nil with bodyErr set when it was not JSON. A scenario
	// decides whether that matters: every document it reads is JSON, so
	// an assertion on a field fails on bodyErr.
	raw     []byte
	body    map[string]any
	bodyErr error
}

// sent records what the target answered. A transport failure ends the
// step here, named target_unreachable by Target.
func (w *world) sent(what string, status int, header http.Header, raw []byte, err error) error {
	if err != nil {
		return err
	}
	w.what, w.status, w.header, w.raw, w.body, w.bodyErr = what, status, header, raw, nil, nil
	if err := json.Unmarshal(raw, &w.body); err != nil {
		w.body, w.bodyErr = nil, err
	}
	return nil
}

func (w *world) freshKey() error {
	w.agent = newAgent()
	thumbprint, err := w.agent.thumbprint()
	if err != nil {
		return err
	}
	w.operational = thumbprint
	return nil
}

// stripKID makes the agent send its key without a kid, so the scenario
// sees the kid the registry gives a key the agent did not name.
func (w *world) stripKID() error {
	w.agent.noKID = true
	return nil
}

// read fetches a path under the base URL, for the routes that take no
// agent, such as /health.
func (w *world) read(ctx context.Context, path string) error {
	status, header, raw, err := TargetFrom(ctx).Get(ctx, path)
	return w.sent("GET "+path, status, header, raw, err)
}

// register registers the agent under a random name in the runner's zone,
// and keeps the body for a retry.
func (w *world) register(ctx context.Context) error {
	body, err := w.agent.registerBody()
	if err != nil {
		return err
	}
	body["fqdn"] = randomName(TargetFrom(ctx).Zone)
	w.agent.registration = body
	return w.postRegistration(ctx, body)
}

// registerSameAgain sends the agent's registration again, with a field
// changed when change names one.
func (w *world) registerSameAgain(ctx context.Context, change string) error {
	if w.agent == nil || w.agent.registration == nil {
		return errors.New("no registration was sent to send again")
	}
	body := maps.Clone(w.agent.registration)
	if change != "" {
		body["display_name"] = "conformance, changed"
	}
	return w.postRegistration(ctx, body)
}

// postRegistration posts body to the registration route and keeps a 201.
func (w *world) postRegistration(ctx context.Context, body map[string]any) error {
	data, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("encoding the registration: %w", err)
	}
	status, header, raw, err := TargetFrom(ctx).Post(ctx, registerPath, data)
	if err := w.sent(registerWhat, status, header, raw, err); err != nil {
		return err
	}
	if status == http.StatusCreated {
		w.keepRegistration()
		w.agent.registered = w.body
	}
	return nil
}

// answersSameRegistration checks a retried registration's answer: want,
// with the body the first registration's 201 carried, member for member.
func (w *world) answersSameRegistration(want int) error {
	if err := w.answers(want); err != nil {
		return err
	}
	if w.agent.registered == nil {
		return errors.New("no registration answered 201 to compare the retry with")
	}
	if !reflect.DeepEqual(w.body, w.agent.registered) {
		return fmt.Errorf("%s returned a body that differs from the registration's 201", w.what)
	}
	return nil
}

// keepRegistration takes the agent's name, its stream and its ISSUANCE
// entry from a 201 to the registration.
func (w *world) keepRegistration() {
	w.agent.fqdn, _ = w.body["fqdn"].(string)
	w.agent.streamID, _ = w.body["stream_id"].(string)
	logRef, _ := w.field("record.lr")
	w.agent.logRef, _ = logRef.(string)
	w.carried, w.carriedErr = carriedEntry(w.body)
}

// registerWhat names the registration in a step's error.
const registerWhat = "POST " + registerPath

// carriedEntry is the issuance_entry a registration answered: the exact
// bytes of the prepared entry, base64 in the JSON body.
func carriedEntry(body map[string]any) ([]byte, error) {
	encoded, _ := body["issuance_entry"].(string)
	if encoded == "" {
		return nil, fmt.Errorf("%s returned no issuance_entry", registerWhat)
	}
	entry, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("%s returned an issuance_entry that is not base64: %w", registerWhat, err)
	}
	return entry, nil
}

// registerPayload posts the file of that name under testdata/requests as
// it is but for {name}, a random name under the runner's zone, so a body
// the runner could not build itself reaches the registry unchanged. The
// outline says what each payload must get.
func (w *world) registerPayload(ctx context.Context, name string) error {
	body, err := corpus.ReadFile("testdata/requests/" + name)
	if err != nil {
		return fmt.Errorf("no payload %q under conformance/testdata/requests", name)
	}
	body = bytes.ReplaceAll(body, []byte("{name}"), []byte(randomName(TargetFrom(ctx).Zone)))
	status, header, raw, err := TargetFrom(ctx).Post(ctx, registerPath, body)
	return w.sent("POST "+registerPath+" with "+name, status, header, raw, err)
}

// registerEntity reads the agent and asks for a second agent named as
// the record.gi it reports, with the same key. A status route that does
// not answer or names no gi ends the step here.
func (w *world) registerEntity(ctx context.Context) error {
	if err := w.readOwnStatus(ctx); err != nil {
		return err
	}
	if err := w.answers(http.StatusOK); err != nil {
		return err
	}
	entity, _ := w.field("record.gi")
	name, _ := entity.(string)
	if name == "" {
		return fmt.Errorf("%s reported no record.gi to register", w.what)
	}
	body, err := w.agent.registerBody()
	if err != nil {
		return err
	}
	body["fqdn"] = name
	data, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("encoding the registration: %w", err)
	}
	status, header, raw, err := TargetFrom(ctx).Post(ctx, registerPath, data)
	return w.sent("POST "+registerPath+" with fqdn "+name, status, header, raw, err)
}

// toldApexZone is the Given of the apex scenario: the runner was told,
// with --apex-zone, a zone the registry holds. Without it the scenario
// is skipped, since the runner cannot name a zone on its own.
func (w *world) toldApexZone(ctx context.Context) error {
	zone := TargetFrom(ctx).ApexZone
	if zone == "" {
		return fmt.Errorf("%w: no --apex-zone names a zone the registry holds", godog.ErrSkip)
	}
	name, err := dnsid.NormalizeFQDN(zone)
	if err != nil {
		return fmt.Errorf("--apex-zone %q is not a DNS name: %w", zone, err)
	}
	w.apexZone = name
	return nil
}

// registerApex asks for a managed agent named as the apex zone, with the
// runner's key, and keeps the name the registry answered with.
func (w *world) registerApex(ctx context.Context) error {
	if w.apexZone == "" {
		return errors.New("no --apex-zone names a zone the registry holds")
	}
	zone := w.apexZone
	body, err := w.agent.registerBody()
	if err != nil {
		return err
	}
	body["fqdn"] = zone
	data, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("encoding the registration: %w", err)
	}
	status, header, raw, err := TargetFrom(ctx).Post(ctx, registerPath, data)
	if err := w.sent("POST "+registerPath+" with fqdn "+zone, status, header, raw, err); err != nil {
		return err
	}
	if status == http.StatusCreated {
		w.keepRegistration()
	}
	return nil
}

// releaseApex revokes the agent the apex scenario registered, or cancels
// it when nothing was submitted.
func (w *world) releaseApex(ctx context.Context, _ *godog.Scenario, _ error) (context.Context, error) {
	if w.apexZone == "" || w.agent.fqdn != w.apexZone {
		return ctx, nil
	}
	release := w.revoke(ctx, "cessationOfOperation")
	if release == nil && w.refuses(http.StatusConflict, "wrong_state") == nil {
		release = w.cancel(ctx)
	}
	if release == nil {
		release = w.answers(http.StatusOK)
	}
	if release != nil {
		release = fmt.Errorf("releasing the apex %s: %w", w.apexZone, release)
	}
	return ctx, release
}

// registered is the Given that brings the agent to the registered state:
// it registers and fails if the registry did not create the agent, so a
// scenario's own steps start from where they say.
func (w *world) registered(ctx context.Context) error {
	if err := w.register(ctx); err != nil {
		return err
	}
	if err := w.answers(http.StatusCreated); err != nil {
		return err
	}
	if w.agent.fqdn == "" {
		return fmt.Errorf("%s returned no fqdn to read the agent under", w.what)
	}
	return nil
}

func (w *world) readOwnStatus(ctx context.Context) error {
	return w.readStatus(ctx, w.agent.fqdn)
}

func (w *world) readStatus(ctx context.Context, fqdn string) error {
	status, header, raw, err := TargetFrom(ctx).Get(ctx, agentPath(fqdn))
	return w.sent("GET "+agentPath(fqdn), status, header, raw, err)
}

// fetchOperationalKey reads the agent's status and fetches the operational
// key document by the URL it reports under record.ku. A
// status that does not answer or names no URL ends the step here.
func (w *world) fetchOperationalKey(ctx context.Context) error {
	rawURL, err := w.operationalKeyURL(ctx)
	if err != nil {
		return err
	}
	return w.fetch(ctx, rawURL)
}

// fetchEntityKey reads the agent's status and fetches the entity key
// document by the URL it reports under record.ek, keeping the record.gi
// beside it for the check on the document's host.
func (w *world) fetchEntityKey(ctx context.Context) error {
	rawURL, err := w.publishedURL(ctx, "record.ek")
	if err != nil {
		return err
	}
	entity, _ := w.field("record.gi")
	if w.entity, _ = entity.(string); w.entity == "" {
		return fmt.Errorf("%s returned no record.gi", w.what)
	}
	return w.fetch(ctx, rawURL)
}

// fetchOperationalKeyOn fetches the operational key document the status
// names with its host spelled as host says, which spellHost expands.
func (w *world) fetchOperationalKeyOn(ctx context.Context, host string) error {
	rawURL, err := w.operationalKeyURL(ctx)
	if err != nil {
		return err
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return fmt.Errorf("%q is not a URL the runner can fetch", rawURL)
	}
	if u.Host, err = spellHost(host, u.Hostname()); err != nil {
		return err
	}
	return w.fetch(ctx, u.String())
}

// spellHost expands a host spelling from a feature file: {name} is name,
// the host a document is served on, {NAME} the same in upper case and
// {zone} the zone it is under. Any other brace is a fault in the feature.
func spellHost(spelling, name string) (string, error) {
	_, zone, ok := strings.Cut(name, ".")
	if !ok {
		return "", fmt.Errorf("the document's host %q has no zone above it", name)
	}
	host := strings.NewReplacer("{name}", name, "{NAME}", strings.ToUpper(name), "{zone}", zone).Replace(spelling)
	if strings.ContainsAny(host, "{}") {
		return "", fmt.Errorf("unknown host spelling %q: the placeholders are {name}, {NAME} and {zone}", spelling)
	}
	return host, nil
}

// operationalKeyURL reads the agent's status and returns the URL it
// reports under record.ku.
func (w *world) operationalKeyURL(ctx context.Context) (string, error) {
	return w.publishedURL(ctx, "record.ku")
}

// fetchStatusDocument reads the agent's status and fetches the status
// document by the URL it reports under record.su.
func (w *world) fetchStatusDocument(ctx context.Context) error {
	rawURL, err := w.publishedURL(ctx, "record.su")
	if err != nil {
		return err
	}
	return w.fetch(ctx, rawURL)
}

// fetchStatusDocumentFor fetches the status document of another name
// where the agent's own is served: the reported URL with its last path
// segment, the agent's name, swapped for fqdn.
func (w *world) fetchStatusDocumentFor(ctx context.Context, fqdn string) error {
	rawURL, err := w.publishedURL(ctx, "record.su")
	if err != nil {
		return err
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return fmt.Errorf("%q is not a URL the runner can fetch", rawURL)
	}
	dir := path.Dir(u.EscapedPath())
	u.Path, u.RawPath = path.Join(dir, fqdn), path.Join(dir, url.PathEscape(fqdn))
	return w.fetch(ctx, u.String())
}

// publishedURL reads the agent's status and returns the URL it reports
// under the given field, such as record.ku. The agent stays as the last
// answer, so a caller can read its other fields, and its record is kept
// for the published record's tags.
func (w *world) publishedURL(ctx context.Context, field string) (string, error) {
	if err := w.readOwnStatus(ctx); err != nil {
		return "", err
	}
	if err := w.answers(http.StatusOK); err != nil {
		return "", err
	}
	if w.bodyErr != nil {
		return "", fmt.Errorf("%s body is not the expected JSON: %w", w.what, w.bodyErr)
	}
	v, ok := w.field(field)
	s, _ := v.(string)
	if !ok || s == "" {
		return "", fmt.Errorf("%s returned no %s", w.what, field)
	}
	w.publication, _ = w.body["record"].(map[string]any)
	return s, nil
}

// fetch gets a document by the URL the registry published it at. Every
// step that reads a document the status or the record names goes through
// it, so Target.Fetch alone decides how the URL's host is reached.
func (w *world) fetch(ctx context.Context, rawURL string) error {
	status, header, raw, err := TargetFrom(ctx).Fetch(ctx, rawURL)
	return w.sent("GET "+rawURL, status, header, raw, err)
}

// answersJWKS checks the operational key document: a JWKS with one
// signing key, as answersSingleKeyJWKS reads it, matched to the one the
// agent registered by RFC 7638 thumbprint, so the kid the registry
// serves need not be one the agent chose.
func (w *world) answersJWKS(want int) error {
	_, got, err := w.answersSingleKeyJWKS(want)
	if err != nil {
		return err
	}
	registered, err := w.agent.thumbprint()
	if err != nil {
		return err
	}
	if got != registered {
		return fmt.Errorf("%s returned a key with thumbprint %s, want the registered key's %s", w.what, got, registered)
	}
	return nil
}

// answersEntityJWKS checks the entity key document as entityJWKS does.
func (w *world) answersEntityJWKS(want int) error {
	_, err := w.entityJWKS(want)
	return err
}

// entityJWKS checks the entity key document and returns its key: a JWKS
// with one signing key, as answersSingleKeyJWKS reads it, on the
// gi host or a name under it, as the draft requires of ek,
// and a key other than the agent's operational key, since the draft
// keeps the two apart.
func (w *world) entityJWKS(want int) (*dnsid.JWK, error) {
	key, got, err := w.answersSingleKeyJWKS(want)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(strings.TrimPrefix(w.what, "GET "))
	if err != nil {
		return nil, fmt.Errorf("%s is not a URL: %w", w.what, err)
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host != w.entity && !strings.HasSuffix(host, "."+w.entity) {
		return nil, fmt.Errorf("%s is on host %q, want the gi %q or a name under it", w.what, host, w.entity)
	}
	if w.operational == "" {
		return nil, errors.New("the runner holds no operational key to tell the entity key from")
	}
	if got == w.operational {
		return nil, fmt.Errorf("%s returned the agent's operational key %s, want a separate entity key", w.what, got)
	}
	return key, nil
}

// answersStatusDocument checks the status document as statusDocument
// reads it and that the state is the one given.
func (w *world) answersStatusDocument(want int, state string) error {
	doc, err := w.statusDocument(want)
	if err != nil {
		return err
	}
	if string(doc.State) != state {
		return fmt.Errorf("%s returned state %q, want %q", w.what, doc.State, state)
	}
	return nil
}

// answersAnyStatusDocument checks the status document as statusDocument
// reads it, in whatever state dnsid-go accepts: the spec suite does not
// know what the operator did with the agent.
func (w *world) answersAnyStatusDocument(want int) error {
	_, err := w.statusDocument(want)
	return err
}

// statusDocument checks the status document the way dnsid-go does when
// it verifies an agent and returns it: the status is want, the body is
// JSON of type application/json that dnsid-go's AgentStatus decodes and
// whose Validate accepts, lastTransitionAt is not in the future, and
// revocationReason is present only when the agent is REVOKED.
func (w *world) statusDocument(want int) (*dnsid.AgentStatus, error) {
	if err := w.answers(want); err != nil {
		return nil, err
	}
	if ct, _, err := mime.ParseMediaType(w.header.Get("Content-Type")); err != nil || ct != "application/json" {
		return nil, fmt.Errorf("%s returned Content-Type %q, want application/json", w.what, w.header.Get("Content-Type"))
	}
	if w.bodyErr != nil {
		return nil, fmt.Errorf("%s returned a body that is not JSON: %w", w.what, w.bodyErr)
	}
	var doc dnsid.AgentStatus
	if err := json.Unmarshal(w.raw, &doc); err != nil {
		return nil, fmt.Errorf("%s returned a body that is not a status document: %w", w.what, err)
	}
	if err := doc.Validate(); err != nil {
		return nil, fmt.Errorf("%s returned a status document dnsid-go rejects: %w", w.what, err)
	}
	if doc.LastTransitionAt.After(time.Now()) {
		return nil, fmt.Errorf("%s returned lastTransitionAt %s, which is in the future", w.what, doc.LastTransitionAt.Format(time.RFC3339))
	}
	if _, present := w.body["revocationReason"]; present && doc.State != dnsid.AgentStateRevoked {
		return nil, fmt.Errorf("%s returned a revocationReason for an agent in state %s", w.what, doc.State)
	}
	return &doc, nil
}

// answersSingleKeyJWKS checks a key document the way a relying party
// reads one and returns its key and the key's RFC 7638 thumbprint. The
// status is want, the body is JSON that dnsid-go parses, and the set
// holds exactly one signing key, with a kid and the alg EdDSA or ES256.
func (w *world) answersSingleKeyJWKS(want int) (*dnsid.JWK, string, error) {
	if err := w.answers(want); err != nil {
		return nil, "", err
	}
	if ct, _, err := mime.ParseMediaType(w.header.Get("Content-Type")); err != nil || ct != "application/json" {
		return nil, "", fmt.Errorf("%s returned Content-Type %q, want application/json", w.what, w.header.Get("Content-Type"))
	}
	set, err := dnsid.ParseJWKS(w.raw)
	if err != nil {
		return nil, "", fmt.Errorf("%s returned a body that is not a JWKS: %w", w.what, err)
	}
	keys := set.SigningKeys()
	if len(keys) != 1 {
		return nil, "", fmt.Errorf("%s returned %d signing keys, want exactly one", w.what, len(keys))
	}
	key := keys[0]
	if key.Kid() == "" {
		return nil, "", fmt.Errorf("%s returned a key with no kid", w.what)
	}
	if alg, ok := key.Raw().Algorithm(); !ok || alg.String() == "" {
		return nil, "", fmt.Errorf("%s returned a key with no alg", w.what)
	} else if alg.String() != string(dnsid.JoseAlgEdDSA) && alg.String() != string(dnsid.JoseAlgES256) {
		return nil, "", fmt.Errorf("%s returned a key with alg %q, want %q or %q", w.what, alg, dnsid.JoseAlgEdDSA, dnsid.JoseAlgES256)
	}
	got, err := key.Thumbprint()
	if err != nil {
		return nil, "", fmt.Errorf("%s returned a key whose thumbprint cannot be computed: %w", w.what, err)
	}
	return key, got, nil
}

// answers checks the status of the last answer.
func (w *world) answers(want int) error {
	if w.status == want {
		return nil
	}
	return fmt.Errorf("%s returned %w, want %d", w.what, refusal(w.status, w.body), want)
}

// listsMetric checks that the last answer, Prometheus's text exposition,
// holds a sample of the named metric: a line that starts with its name
// followed by a space or its labels.
func (w *world) listsMetric(name string) error {
	for line := range strings.Lines(string(w.raw)) {
		if rest, ok := strings.CutPrefix(line, name); ok && (strings.HasPrefix(rest, " ") || strings.HasPrefix(rest, "{")) {
			return nil
		}
	}
	return fmt.Errorf("%s lists no metric %s", w.what, name)
}

// answersWith checks the status, then each row of the table against the
// body: a field path such as record.ku and a literal value, or one of the
// markers <non-empty>, <empty>, <absent>, <normalised>, <as registered>
// and <that zone>.
func (w *world) answersWith(want int, table *godog.Table) error {
	if err := w.answers(want); err != nil {
		return err
	}
	if w.bodyErr != nil {
		return fmt.Errorf("%s body is not the expected JSON: %w", w.what, w.bodyErr)
	}
	for _, row := range table.Rows {
		if len(row.Cells) != 2 {
			return fmt.Errorf("a row is a field and a value, got %d cells", len(row.Cells))
		}
		if err := w.expect(row.Cells[0].Value, row.Cells[1].Value); err != nil {
			return err
		}
	}
	return nil
}

// refuses checks a refused request: the status is want, the body is the
// reference API's error shape, and the code is the one given, if any.
func (w *world) refuses(want int, code string) error {
	if w.status != want {
		return fmt.Errorf("%s returned HTTP %d, want %d", w.what, w.status, want)
	}
	if w.bodyErr != nil {
		return fmt.Errorf("%s body is not the expected JSON: %w", w.what, w.bodyErr)
	}
	got, _ := w.body["error"].(string)
	if got == "" {
		return fmt.Errorf("%s returned no error code", w.what)
	}
	if code != "" && got != code {
		return fmt.Errorf("%s returned error code %q, want %q", w.what, got, code)
	}
	return nil
}

// refusesNaming checks the refusal as refuses does and that its message
// contains one of two phrases.
func (w *world) refusesNaming(want int, code, one, other string) error {
	if err := w.refuses(want, code); err != nil {
		return err
	}
	message, _ := w.body["message"].(string)
	if !strings.Contains(message, one) && !strings.Contains(message, other) {
		return fmt.Errorf("%s returned the message %q, want one naming %q or %q", w.what, message, one, other)
	}
	return nil
}

// field walks a dotted path such as record.ku through the body.
func (w *world) field(path string) (any, bool) {
	var cur any = w.body
	for _, k := range strings.Split(path, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		if cur, ok = m[k]; !ok {
			return nil, false
		}
	}
	return cur, true
}

// expect checks one field of the body against a literal or a marker.
func (w *world) expect(path, want string) error {
	v, ok := w.field(path)
	s, _ := v.(string)
	note := ""
	switch want {
	case "<non-empty>":
		if !ok || s == "" {
			return fmt.Errorf("%s returned no %s", w.what, path)
		}
		return nil
	case "<absent>":
		if ok {
			return fmt.Errorf("%s returned %s %v, want none", w.what, path, v)
		}
		return nil
	case "<empty>":
		list, isList := v.([]any)
		if !ok || !isList {
			return fmt.Errorf("%s returned no %s list", w.what, path)
		}
		if len(list) > 0 {
			return fmt.Errorf("%s returned %s with %d entries, want none", w.what, path, len(list))
		}
		return nil
	case "<normalised>":
		if !ok {
			return fmt.Errorf("%s returned no %s", w.what, path)
		}
		normalized, err := dnsid.NormalizeFQDN(s)
		if err != nil {
			return fmt.Errorf("%s returned %s %q, which is not a valid name: %w", w.what, path, s, err)
		}
		if s != normalized {
			return fmt.Errorf("%s returned %s %q, want its normalized form %q", w.what, path, s, normalized)
		}
		return nil
	case "<as registered>":
		switch path {
		case "fqdn":
			want = w.agent.fqdn
		case "stream_id":
			want = w.agent.streamID
		default:
			return fmt.Errorf("<as registered> applies to fqdn and stream_id, not %s", path)
		}
		note = " as registered"
	case "<that zone>":
		if path != "fqdn" {
			return fmt.Errorf("<that zone> applies to fqdn, not %s", path)
		}
		want = w.apexZone
		note = " as --apex-zone names it"
	}
	if !ok {
		return fmt.Errorf("%s returned no %s", w.what, path)
	}
	if got := fmt.Sprint(v); got != want {
		return fmt.Errorf("%s returned %s %q, want %q%s", w.what, path, got, want, note)
	}
	return nil
}
