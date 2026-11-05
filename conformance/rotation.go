package conformance

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
)

// The tlog-key-rotation-prepare feature's steps: the runner, holding a
// second key, asks the registry to prepare the KEY_ROTATION entry and
// checks it the way dnsid-go reads one.

// refusedKeys holds the keys a scenario sends as a new key the registry
// must refuse, mirrored from testkeys.
//
//go:embed testdata/keys/x25519.json testdata/keys/p256.json
var refusedKeys embed.FS

func keyRotationPreparePath(fqdn string) string {
	return "/api/v1/agent/" + url.PathEscape(fqdn) + "/tlog/key-rotation/prepare"
}

// holdNewKey generates the key the agent rotates to.
func (w *world) holdNewKey() error {
	w.newKeys = dnsid.GenerateEd25519KeyProvider()
	return nil
}

// jwkThumbprint is the RFC 7638 thumbprint of kp's active key.
func jwkThumbprint(kp *dnsid.LocalKeyProvider) (string, error) {
	key := kp.JWK()
	if key == nil {
		return "", errors.New("the key provider has no active key")
	}
	sum, err := key.Thumbprint(crypto.SHA256)
	if err != nil {
		return "", fmt.Errorf("computing a key's thumbprint: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(sum), nil
}

// newPublicJWK is the new key's public JWK as dnsid-go sends it.
func (w *world) newPublicJWK() (json.RawMessage, error) {
	if w.newKeys == nil {
		return nil, errors.New("the runner holds no new key: the scenario generates one first")
	}
	raw, err := json.Marshal(w.newKeys.JWK())
	if err != nil {
		return nil, fmt.Errorf("encoding the new key: %w", err)
	}
	return raw, nil
}

// postRotation posts the prepare route for fqdn with previous as
// previous_key_id and key as public_key.
func (w *world) postRotation(ctx context.Context, fqdn, previous string, key json.RawMessage) error {
	data, err := json.Marshal(map[string]any{"previous_key_id": previous, "public_key": key})
	if err != nil {
		return fmt.Errorf("encoding the rotation: %w", err)
	}
	path := keyRotationPreparePath(fqdn)
	status, header, raw, err := TargetFrom(ctx).Post(ctx, path, data)
	return w.sent("POST "+path, status, header, raw, err)
}

// prepareRotationTo posts the prepare route for the agent, naming its
// current key by thumbprint, as dnsid-go does, and sending key.
func (w *world) prepareRotationTo(ctx context.Context, key json.RawMessage) error {
	previous, err := w.agent.thumbprint()
	if err != nil {
		return err
	}
	return w.postRotation(ctx, w.agent.domain, previous, key)
}

func (w *world) prepareRotation(ctx context.Context) error {
	key, err := w.newPublicJWK()
	if err != nil {
		return err
	}
	return w.prepareRotationTo(ctx, key)
}

// prepareRotationNamingNew names the new key as the one being replaced.
func (w *world) prepareRotationNamingNew(ctx context.Context) error {
	key, err := w.newPublicJWK()
	if err != nil {
		return err
	}
	previous, err := jwkThumbprint(w.newKeys)
	if err != nil {
		return err
	}
	return w.postRotation(ctx, w.agent.domain, previous, key)
}

func (w *world) prepareRotationToCurrent(ctx context.Context) error {
	key, err := w.agent.publicJWK()
	if err != nil {
		return err
	}
	return w.prepareRotationTo(ctx, key)
}

// prepareRotationToFixture sends the key file of that name under
// testdata/keys as the new key.
func (w *world) prepareRotationToFixture(ctx context.Context, name string) error {
	key, err := refusedKeys.ReadFile("testdata/keys/" + name)
	if err != nil {
		return fmt.Errorf("no key %q the runner embeds under conformance/testdata/keys", name)
	}
	return w.prepareRotationTo(ctx, key)
}

// prepareRotationFor posts the prepare route for a name the runner did
// not register.
func (w *world) prepareRotationFor(ctx context.Context, fqdn string) error {
	key, err := w.newPublicJWK()
	if err != nil {
		return err
	}
	previous, err := w.agent.thumbprint()
	if err != nil {
		return err
	}
	return w.postRotation(ctx, fqdn, previous, key)
}

// hasPreparedRotation is the Given that prepares the rotation and keeps
// the entry, checked as answersRotation checks it.
func (w *world) hasPreparedRotation(ctx context.Context) error {
	if err := w.prepareRotation(ctx); err != nil {
		return err
	}
	return w.answersRotation(http.StatusOK)
}

// answersRotation checks the prepare route's answer the way dnsid-go
// reads a preparation: never cached, the body a KEY_ROTATION of the
// registration's stream naming the agent, the current key by thumbprint
// and the new key whole, chained at seq 1 to the ISSUANCE the runner
// submitted, wanting both operational signatures and holding none. It
// keeps the entry.
func (w *world) answersRotation(want int) error {
	if err := w.answers(want); err != nil {
		return err
	}
	if cc := w.header.Get("Cache-Control"); cc != "no-store" {
		return fmt.Errorf("%s returned Cache-Control %q, want no-store", w.what, cc)
	}
	if w.entry == nil {
		return errors.New("the runner holds no ISSUANCE it submitted: the scenario activates the agent first")
	}
	var envelope struct {
		LR   string          `json:"lr"`
		Seq  *uint64         `json:"seq"`
		Prev string          `json:"prev_event_id"`
		Hash string          `json:"prev_state_hash"`
		Sigs json.RawMessage `json:"sigs"`
	}
	if err := json.Unmarshal(w.raw, &envelope); err != nil {
		return fmt.Errorf("%s returned a body that is not JSON: %w", w.what, err)
	}
	if envelope.LR != w.issuanceLR {
		return fmt.Errorf("%s returned an entry naming lr %q, want the registration's stream %q", w.what, envelope.LR, w.issuanceLR)
	}
	client, err := c2sptlog.New(envelope.LR)
	if err != nil {
		return fmt.Errorf("%s returned an entry naming lr %q that dnsid-go refuses: %w", w.what, envelope.LR, err)
	}
	prepared, err := client.ParsePreparedEvent(w.raw)
	if err != nil {
		return fmt.Errorf("%s returned a body dnsid-go does not accept as a prepared entry: %w", w.what, err)
	}
	event, err := prepared.Event()
	if err != nil {
		return fmt.Errorf("%s returned a prepared entry that is not a lifecycle event: %w", w.what, err)
	}
	issuance, err := client.ParsePreparedEvent(w.entry)
	if err != nil {
		return fmt.Errorf("parsing the ISSUANCE the runner submitted: %w", err)
	}
	issued, err := issuance.Event()
	if err != nil {
		return fmt.Errorf("reading the ISSUANCE the runner submitted: %w", err)
	}
	current, err := w.agent.thumbprint()
	if err != nil {
		return err
	}
	next, err := jwkThumbprint(w.newKeys)
	if err != nil {
		return err
	}
	switch {
	case event.Type != dnsidlog.LogEventKeyRotation:
		return fmt.Errorf("%s returned a %s entry, want KEY_ROTATION", w.what, event.Type)
	case event.Domain != w.agent.domain:
		return fmt.Errorf("%s returned an entry for %q, want the agent %q", w.what, event.Domain, w.agent.domain)
	case event.Timestamp.Before(issued.Timestamp):
		return fmt.Errorf("%s returned an entry timestamped before the ISSUANCE it follows", w.what)
	case event.PreviousOperationalThumbprint != current:
		return fmt.Errorf("%s returned prev_thumb %s, want the current key's %s", w.what, event.PreviousOperationalThumbprint, current)
	case event.NewOperationalThumbprint != next:
		return fmt.Errorf("%s returned new_thumb %s, want the new key's %s", w.what, event.NewOperationalThumbprint, next)
	case event.NewOperationalPublicKey == nil:
		return fmt.Errorf("%s returned an entry without new_ku", w.what)
	}
	if kid, _ := event.NewOperationalPublicKey.KeyID(); kid != w.newKeys.ListKeyIds()[0] {
		return fmt.Errorf("%s returned new_ku with kid %q, want the kid the agent sent, %q", w.what, kid, w.newKeys.ListKeyIds()[0])
	}
	if alg, ok := event.NewOperationalPublicKey.Algorithm(); !ok || alg.String() != string(dnsid.JoseAlgEdDSA) {
		return fmt.Errorf("%s returned new_ku without alg EdDSA", w.what)
	}
	if envelope.Seq == nil || *envelope.Seq != 1 {
		return fmt.Errorf("%s returned an entry without seq 1, the one after the ISSUANCE", w.what)
	}
	if id := c2sptlog.EventID(issuance.SignedBytes()); envelope.Prev != id {
		return fmt.Errorf("%s returned prev_event_id %q, want the ISSUANCE's event ID %q", w.what, envelope.Prev, id)
	}
	if hash := activeStateHash(w.agent.domain, issued.InitialEntityThumbprint, current); envelope.Hash != hash {
		return fmt.Errorf("%s returned prev_state_hash %q, want the hash of the ACTIVE state the ISSUANCE leaves, %q", w.what, envelope.Hash, hash)
	}
	if envelope.Sigs != nil {
		return fmt.Errorf("%s returned an entry that already carries signatures", w.what)
	}
	roles := prepared.RequiredSignatures()
	if !slices.Contains(roles, c2sptlog.SignerPreviousOperational) || !slices.Contains(roles, c2sptlog.SignerNewOperational) {
		return fmt.Errorf("%s returned an entry wanting %v, want the previous and the new operational signatures", w.what, roles)
	}
	w.rotation = bytes.Clone(w.raw)
	return nil
}

// activeStateHash is the log method's hash of the ACTIVE state (Section
// 13.1): base64url(SHA-256("dnsid-c2sp-state-v1" || JCS(state))).
func activeStateHash(fqdn, entityThumb, operationalThumb string) string {
	state := struct {
		EntityThumb      string `json:"entity_thumb"`
		FQDN             string `json:"fqdn"`
		OperationalThumb string `json:"operational_thumb"`
		Status           string `json:"status"`
	}{entityThumb, fqdn, operationalThumb, string(dnsidlog.AgentStateActive)}
	var canonical bytes.Buffer
	enc := json.NewEncoder(&canonical)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(state)
	digest := sha256.New()
	digest.Write([]byte("dnsid-c2sp-state-v1"))
	digest.Write(bytes.TrimSuffix(canonical.Bytes(), []byte("\n")))
	return base64.RawURLEncoding.EncodeToString(digest.Sum(nil))
}

// signRotationAndSubmit adds the old key's prev_op and the new key's
// new_op signatures over the prepared entry's signed bytes and submits
// it. It signs through the event's fields, since dnsid-go's
// SignPreparedEvent reads the stream's history to find the old key.
func (w *world) signRotationAndSubmit(ctx context.Context) error {
	if w.rotation == nil {
		return errors.New("the runner holds no prepared rotation: the scenario prepares one first")
	}
	client, err := c2sptlog.New(w.issuanceLR)
	if err != nil {
		return fmt.Errorf("the log reference %q: %w", w.issuanceLR, err)
	}
	prepared, err := client.ParsePreparedEvent(w.rotation)
	if err != nil {
		return fmt.Errorf("parsing the prepared rotation: %w", err)
	}
	event, err := prepared.Event()
	if err != nil {
		return fmt.Errorf("reading the prepared rotation: %w", err)
	}
	var chain struct {
		Seq  uint64 `json:"seq"`
		Prev string `json:"prev_event_id"`
		Hash string `json:"prev_state_hash"`
	}
	if err := json.Unmarshal(w.rotation, &chain); err != nil {
		return fmt.Errorf("reading the prepared rotation's chain: %w", err)
	}
	old, err := w.agent.keys.Sign(prepared.SignedBytes())
	if err != nil {
		return fmt.Errorf("signing with the current key: %w", err)
	}
	next, err := w.newKeys.Sign(prepared.SignedBytes())
	if err != nil {
		return fmt.Errorf("signing with the new key: %w", err)
	}
	event.PreviousOperationalKid, event.PreviousOperationalSignature = old.Kid, base64.RawURLEncoding.EncodeToString(old.Signature)
	event.NewOperationalKid, event.NewOperationalSignature = next.Kid, base64.RawURLEncoding.EncodeToString(next.Signature)
	signed, err := client.PrepareEventWithChain(event, c2sptlog.Chain{Sequence: chain.Seq, PreviousEventID: chain.Prev, PreviousStateHash: chain.Hash})
	if err != nil {
		return fmt.Errorf("adding the signatures to the prepared rotation: %w", err)
	}
	if !bytes.Equal(signed.SignedBytes(), prepared.SignedBytes()) {
		return errors.New("the signed bytes of the rotation changed when it was signed")
	}
	entry, err := signed.Bytes()
	if err != nil {
		return fmt.Errorf("encoding the signed rotation: %w", err)
	}
	w.entry = entry
	return w.submit(ctx, entry)
}
