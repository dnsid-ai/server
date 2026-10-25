package conformance

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"strings"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/lestrrat-go/jwx/v3/jwk"
)

// recordPath is the reference API's canonical record route for an agent,
// and signaturePath its signature route.
func recordPath(fqdn string) string {
	return "/api/v1/agent/" + url.PathEscape(fqdn) + "/record"
}

func signaturePath(fqdn string) string {
	return "/api/v1/agent/" + url.PathEscape(fqdn) + "/signature"
}

// learnedEntityKey is the Given that fetches the entity key document and
// keeps the key it holds: its kid, which the record names as the signing
// key, and its public key, which the record's signature verifies against.
func (w *world) learnedEntityKey(ctx context.Context) error {
	if err := w.fetchEntityKey(ctx); err != nil {
		return err
	}
	key, err := w.entityJWKS(http.StatusOK)
	if err != nil {
		return err
	}
	pub, err := ed25519Public(key)
	if err != nil {
		return fmt.Errorf("%s returned an entity key that is not an Ed25519 key: %w", w.what, err)
	}
	w.entityKid, w.entityKey = key.Kid(), pub
	return nil
}

// ed25519Public is the Ed25519 public key a served JWK holds.
func ed25519Public(key *dnsid.JWK) (ed25519.PublicKey, error) {
	var pub ed25519.PublicKey
	if err := jwk.Export(key.Raw(), &pub); err != nil {
		return nil, err
	}
	return pub, nil
}

// askCanonicalRecord posts the record request the way dnsid-go's client
// does, naming the entity key as the key that signs.
func (w *world) askCanonicalRecord(ctx context.Context) error {
	body, err := json.Marshal(map[string]string{"signingKid": w.entityKid})
	if err != nil {
		return fmt.Errorf("encoding the record request: %w", err)
	}
	path := recordPath(w.agent.domain)
	status, header, raw, err := TargetFrom(ctx).Post(ctx, path, body)
	return w.sent("POST "+path, status, header, raw, err)
}

// fetchedCanonicalRecord is the Given that asks for the canonical record
// and keeps it, so the signature scenario can compare the signed record
// to it.
func (w *world) fetchedCanonicalRecord(ctx context.Context) error {
	if err := w.askCanonicalRecord(ctx); err != nil {
		return err
	}
	return w.answersCanonicalRecord(http.StatusOK)
}

// askSignature posts the signature request. The registry holds the
// entity key and signs, so the signature sent is a placeholder.
func (w *world) askSignature(ctx context.Context) error {
	path := signaturePath(w.agent.domain)
	status, header, raw, err := TargetFrom(ctx).Post(ctx, path, []byte(`{"signature":""}`))
	return w.sent("POST "+path, status, header, raw, err)
}

// answersCanonicalRecord checks the record answer: the agent's fqdn, the
// entity key's kid as signingKid, canonical content that dnsid-go parses
// as an unsigned record of the current profile, tags equal to that
// record's, and the record's gi, ek, ku, su and lr equal to what the
// status published, with no cu since the runner registered none.
func (w *world) answersCanonicalRecord(want int) error {
	if err := w.answers(want); err != nil {
		return err
	}
	if w.bodyErr != nil {
		return fmt.Errorf("%s body is not the expected JSON: %w", w.what, w.bodyErr)
	}
	if fqdn, _ := w.body["fqdn"].(string); fqdn != w.agent.domain {
		return fmt.Errorf("%s returned fqdn %q, want %q as registered", w.what, fqdn, w.agent.domain)
	}
	if kid, _ := w.body["signingKid"].(string); kid != w.entityKid {
		return fmt.Errorf("%s returned signingKid %q, want the entity key's %q", w.what, kid, w.entityKid)
	}
	canonical, _ := w.body["canonicalContent"].(string)
	if canonical == "" {
		return fmt.Errorf("%s returned no canonicalContent", w.what)
	}
	rec, err := dnsid.ParseUnsignedCanonical(canonical)
	if err != nil {
		return fmt.Errorf("%s returned canonicalContent that dnsid-go does not parse: %w", w.what, err)
	}
	tags := stringMap(w.body["tags"])
	if tags == nil {
		return fmt.Errorf("%s returned no tags", w.what)
	}
	if !maps.Equal(tags, rec.Tags()) {
		return fmt.Errorf("%s returned tags %v, want the canonical content's %v", w.what, tags, rec.Tags())
	}
	if rec.Version != dnsid.DefaultPublishProfile {
		return fmt.Errorf("%s returned a record with v %q, want %q", w.what, rec.Version, dnsid.DefaultPublishProfile)
	}
	for _, tag := range []struct{ name, field, got string }{
		{"gi", "governance_id", rec.GovernanceID},
		{"ek", "ek_url", rec.EntityKeyURI},
		{"ku", "ku_url", rec.KeyURI},
		{"su", "status_url", rec.StatusURI},
		{"lr", "log_ref", rec.LogRef},
	} {
		want, _ := w.publication[tag.field].(string)
		if want == "" {
			return fmt.Errorf("the status published no publication_config.%s to check %s against", tag.field, tag.name)
		}
		if tag.got != want {
			return fmt.Errorf("%s returned a record with %s %q, want the published publication_config.%s %q", w.what, tag.name, tag.got, tag.field, want)
		}
	}
	if rec.Capabilities != "" {
		return fmt.Errorf("%s returned a record with cu %q, want none: the runner registered no capabilities URL", w.what, rec.Capabilities)
	}
	w.canonical = canonical
	return nil
}

// answersSignedRecord checks the signature answer: the agent's fqdn,
// status publishing, and exactly one TXT record at _dnsid.<fqdn>.
// whose value is the agent's signed record as checkSignedTXT reads it.
// Any other record the registry publishes beside it is not looked at.
func (w *world) answersSignedRecord(want int) error {
	records, err := w.signatureAnswer(want)
	if err != nil {
		return err
	}
	var txt []map[string]any
	for _, record := range records {
		if name, _ := record["name"].(string); name == recordName(w.agent.domain) {
			txt = append(txt, record)
		}
	}
	if len(txt) != 1 {
		return fmt.Errorf("%s returned %d records named %q, want exactly one", w.what, len(txt), recordName(w.agent.domain))
	}
	return w.checkSignedTXT(txt[0])
}

// answersPublishedRecords checks the signature answer as the records the
// registry published for the agent: the signed TXT record, the address
// record at the agent's own name if the registry publishes one, and
// nothing else. It keeps the records for answersSameRecords.
func (w *world) answersPublishedRecords(want int) error {
	records, err := w.signatureAnswer(want)
	if err != nil {
		return err
	}
	var txt, address int
	for _, record := range records {
		name, _ := record["name"].(string)
		switch name {
		case recordName(w.agent.domain):
			txt++
			if err := w.checkSignedTXT(record); err != nil {
				return err
			}
		case w.agent.domain + ".":
			address++
			if err := w.checkAddressRecord(record); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%s returned a record named %q, want only %q and %q", w.what, name, recordName(w.agent.domain), w.agent.domain+".")
		}
	}
	if txt != 1 {
		return fmt.Errorf("%s returned %d records named %q, want exactly one", w.what, txt, recordName(w.agent.domain))
	}
	if address > 1 {
		return fmt.Errorf("%s returned %d address records at %q, want at most one", w.what, address, w.agent.domain+".")
	}
	w.records = w.body["records"]
	return nil
}

// answersSameRecords checks that the signature answer carries the records
// answersPublishedRecords kept, so a second call republished the same.
func (w *world) answersSameRecords(want int) error {
	if _, err := w.signatureAnswer(want); err != nil {
		return err
	}
	if w.records == nil {
		return errors.New("no earlier signature answer to compare the records with")
	}
	if !reflect.DeepEqual(w.body["records"], w.records) {
		return fmt.Errorf("%s returned records that differ from the earlier answer's: got %v, want %v", w.what, w.body["records"], w.records)
	}
	return nil
}

// signatureAnswer checks what every signature answer has: the status,
// the agent's fqdn, status publishing and a non-empty records list of
// objects, which it returns.
func (w *world) signatureAnswer(want int) ([]map[string]any, error) {
	if err := w.answers(want); err != nil {
		return nil, err
	}
	if w.bodyErr != nil {
		return nil, fmt.Errorf("%s body is not the expected JSON: %w", w.what, w.bodyErr)
	}
	if fqdn, _ := w.body["fqdn"].(string); fqdn != w.agent.domain {
		return nil, fmt.Errorf("%s returned fqdn %q, want %q as registered", w.what, fqdn, w.agent.domain)
	}
	if status, _ := w.body["status"].(string); status != "publishing" {
		return nil, fmt.Errorf("%s returned status %q, want \"publishing\"", w.what, status)
	}
	list, _ := w.body["records"].([]any)
	if len(list) == 0 {
		return nil, fmt.Errorf("%s returned no records", w.what)
	}
	records := make([]map[string]any, 0, len(list))
	for _, item := range list {
		record, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%s returned a record that is not an object: %v", w.what, item)
		}
		records = append(records, record)
	}
	return records, nil
}

// recordName is the owner name of an agent's _dnsid record, absolute.
func recordName(fqdn string) string {
	return "_dnsid." + fqdn + "."
}

// checkSignedTXT checks one record as the agent's signed TXT record: type
// TXT with a positive TTL and a value dnsid-go parses and validates for
// the agent, whose unsigned content is the canonical content fetched
// before, and whose sg checkSignature accepts.
func (w *world) checkSignedTXT(record map[string]any) error {
	if typ, _ := record["type"].(string); typ != "TXT" {
		return fmt.Errorf("%s returned a record of type %q, want TXT", w.what, typ)
	}
	if err := w.checkTTL(record); err != nil {
		return err
	}
	value, _ := record["value"].(string)
	rec, err := dnsid.ParseTXTRecord(value)
	if err != nil {
		return fmt.Errorf("%s returned a record value that dnsid-go does not parse: %w", w.what, err)
	}
	if err := rec.Validate(w.agent.domain); err != nil {
		return fmt.Errorf("%s returned a record that does not validate for %s: %w", w.what, w.agent.domain, err)
	}
	if got := string(rec.CanonicalContent()); got != w.canonical {
		return fmt.Errorf("%s returned a record whose unsigned content is %q, want the canonical content %q", w.what, got, w.canonical)
	}
	return checkSignature(w.what+" returned", rec, w.entityKey, w.entityKid)
}

// checkSignature checks a record's sg the way dnsid-go verifies one for
// the current profile: bare base64url without padding, 64 bytes, an
// Ed25519 signature over the canonical content by the entity key named
// by kid. Messages start with subject, which says where the record came
// from.
func checkSignature(subject string, rec *dnsid.TXTRecord, key ed25519.PublicKey, kid string) error {
	if strings.ContainsAny(rec.Signature, ":=") {
		return fmt.Errorf("%s sg %q, want bare base64url without padding", subject, rec.Signature)
	}
	sig, err := base64.RawURLEncoding.DecodeString(rec.Signature)
	if err != nil {
		return fmt.Errorf("%s sg that is not base64url: %w", subject, err)
	}
	if len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("%s a %d-byte signature, want %d", subject, len(sig), ed25519.SignatureSize)
	}
	if !ed25519.Verify(key, rec.CanonicalContent(), sig) {
		return fmt.Errorf("%s a signature that does not verify against the entity key %s", subject, kid)
	}
	return nil
}

// checkAddressRecord checks one record as the agent's address record: an
// A with an IPv4 address, an AAAA with an IPv6 address or a CNAME with
// an absolute name, and a positive TTL.
func (w *world) checkAddressRecord(record map[string]any) error {
	if err := w.checkTTL(record); err != nil {
		return err
	}
	typ, _ := record["type"].(string)
	value, _ := record["value"].(string)
	switch typ {
	case "A":
		if ip := net.ParseIP(value); ip == nil || ip.To4() == nil {
			return fmt.Errorf("%s returned an A record with value %q, want an IPv4 address", w.what, value)
		}
	case "AAAA":
		if ip := net.ParseIP(value); ip == nil || ip.To4() != nil {
			return fmt.Errorf("%s returned an AAAA record with value %q, want an IPv6 address", w.what, value)
		}
	case "CNAME":
		if _, err := dnsid.NormalizeFQDN(value); err != nil || !strings.HasSuffix(value, ".") {
			return fmt.Errorf("%s returned a CNAME record with value %q, want an absolute name", w.what, value)
		}
	default:
		return fmt.Errorf("%s returned a record of type %q at %q, want A, AAAA or CNAME", w.what, typ, w.agent.domain+".")
	}
	return nil
}

// checkTTL checks that the record's ttl is a positive integer.
func (w *world) checkTTL(record map[string]any) error {
	if ttl, _ := record["ttl"].(float64); ttl <= 0 || ttl != math.Trunc(ttl) {
		return fmt.Errorf("%s returned a record with ttl %v, want a positive integer", w.what, record["ttl"])
	}
	return nil
}

// stringMap reads a JSON object of strings, nil when v is not one.
func stringMap(v any) map[string]string {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		s, ok := v.(string)
		if !ok {
			return nil
		}
		out[k] = s
	}
	return out
}
