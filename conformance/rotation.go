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
	"embed"
	"encoding/base64"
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

// The tlog-key-rotation-prepare feature's steps: the runner, holding a
// second key, asks the registry to prepare the KEY_ROTATION entry and
// checks it the way dnsid-go reads one.

// refusedKeys holds the keys a scenario sends as a new key the registry
// must refuse, mirrored from testkeys.
//
//go:embed testdata/keys/x25519.json testdata/keys/p256.json
var refusedKeys embed.FS

func keyRotationPreparePath(fqdn string) string {
	return "/v2/agent/" + url.PathEscape(fqdn) + "/prepare/key-rotation"
}

// holdNewKey generates the key the agent rotates to.
func (w *world) holdNewKey() error {
	w.newKeys = dnsid.GenerateEd25519KeyProvider()
	return nil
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
	return w.postRotationBody(ctx, fqdn, map[string]any{"previous_key_id": previous, "public_key": key})
}

// postRotationBody posts the prepare route for fqdn with body as JSON.
func (w *world) postRotationBody(ctx context.Context, fqdn string, body map[string]any) error {
	data, err := json.Marshal(body)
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
	return w.postRotation(ctx, w.agent.fqdn, previous, key)
}

func (w *world) prepareRotation(ctx context.Context) error {
	key, err := w.newPublicJWK()
	if err != nil {
		return err
	}
	return w.prepareRotationTo(ctx, key)
}

// prepareRotationUnknownMember prepares the rotation with a body that also
// carries a member the contract does not define.
func (w *world) prepareRotationUnknownMember(ctx context.Context) error {
	key, err := w.newPublicJWK()
	if err != nil {
		return err
	}
	previous, err := w.agent.thumbprint()
	if err != nil {
		return err
	}
	return w.postRotationBody(ctx, w.agent.fqdn, map[string]any{"previous_key_id": previous, "public_key": key, "comment": "not in the contract"})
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
	return w.postRotation(ctx, w.agent.fqdn, previous, key)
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
	case event.Domain != w.agent.fqdn:
		return fmt.Errorf("%s returned an entry for %q, want the agent %q", w.what, event.Domain, w.agent.fqdn)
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
	if hash := dnsidcrypto.StateHash(w.agent.fqdn, string(dnsidlog.AgentStateActive), issued.InitialEntityThumbprint, current); envelope.Hash != hash {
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

// signRotation signs rotation, a prepared KEY_ROTATION, with previous
// as prev_op and next as new_op, leaving out a role whose key is nil,
// after edit changes the event. It signs through the event's fields,
// since dnsid-go's SignPreparedEvent reads the stream's history to find
// the old key.
func (w *world) signRotation(rotation []byte, previous, next *dnsid.LocalKeyProvider, edit func(*dnsidlog.LogEvent)) ([]byte, error) {
	if rotation == nil {
		return nil, errors.New("the runner holds no prepared rotation: the scenario prepares one first")
	}
	client, err := c2sptlog.New(w.issuanceLR)
	if err != nil {
		return nil, fmt.Errorf("the log reference %q: %w", w.issuanceLR, err)
	}
	prepared, err := client.ParsePreparedEvent(rotation)
	if err != nil {
		return nil, fmt.Errorf("parsing the prepared rotation: %w", err)
	}
	event, err := prepared.Event()
	if err != nil {
		return nil, fmt.Errorf("reading the prepared rotation: %w", err)
	}
	var fields struct {
		Seq  uint64 `json:"seq"`
		Prev string `json:"prev_event_id"`
		Hash string `json:"prev_state_hash"`
	}
	if err := json.Unmarshal(rotation, &fields); err != nil {
		return nil, fmt.Errorf("reading the prepared rotation's chain: %w", err)
	}
	chain := c2sptlog.Chain{Sequence: fields.Seq, PreviousEventID: fields.Prev, PreviousStateHash: fields.Hash}
	if edit != nil {
		edit(&event)
	}
	unsigned, err := client.PrepareEventWithChain(event, chain)
	if err != nil {
		return nil, fmt.Errorf("preparing the changed rotation: %w", err)
	}
	if previous != nil {
		sig, err := previous.Sign(unsigned.SignedBytes())
		if err != nil {
			return nil, fmt.Errorf("signing with the previous key: %w", err)
		}
		event.PreviousOperationalKid, event.PreviousOperationalSignature = sig.Kid, base64.RawURLEncoding.EncodeToString(sig.Signature)
	}
	if next != nil {
		sig, err := next.Sign(unsigned.SignedBytes())
		if err != nil {
			return nil, fmt.Errorf("signing with the new key: %w", err)
		}
		event.NewOperationalKid, event.NewOperationalSignature = sig.Kid, base64.RawURLEncoding.EncodeToString(sig.Signature)
	}
	signed, err := client.PrepareEventWithChain(event, chain)
	if err != nil {
		return nil, fmt.Errorf("adding the signatures to the prepared rotation: %w", err)
	}
	if !bytes.Equal(signed.SignedBytes(), unsigned.SignedBytes()) {
		return nil, errors.New("the signed bytes of the rotation changed when it was signed")
	}
	entry, err := signed.Bytes()
	if err != nil {
		return nil, fmt.Errorf("encoding the signed rotation: %w", err)
	}
	return entry, nil
}

// submitRotation signs the prepared rotation as signRotation does and
// submits it for fqdn, keeping it as the entry submitted.
func (w *world) submitRotation(ctx context.Context, fqdn string, previous, next *dnsid.LocalKeyProvider, edit func(*dnsidlog.LogEvent)) error {
	entry, err := w.signRotation(w.rotation, previous, next, edit)
	if err != nil {
		return err
	}
	w.entry = entry
	path := entriesPath(fqdn)
	status, header, raw, err := TargetFrom(ctx).Post(ctx, path, entry)
	return w.sent("POST "+path, status, header, raw, err)
}

func (w *world) signRotationAndSubmit(ctx context.Context) error {
	return w.submitRotation(ctx, w.agent.fqdn, w.agent.keys, w.newKeys, nil)
}

func (w *world) signRotationAndSubmitFor(ctx context.Context, fqdn string) error {
	return w.submitRotation(ctx, fqdn, w.agent.keys, w.newKeys, nil)
}

func (w *world) signRotationPreviousAlone(ctx context.Context) error {
	return w.submitRotation(ctx, w.agent.fqdn, w.agent.keys, nil, nil)
}

// signRotationThirdPrevious makes prev_op with a fresh key that is
// neither the agent's nor the new one.
func (w *world) signRotationThirdPrevious(ctx context.Context) error {
	return w.submitRotation(ctx, w.agent.fqdn, dnsid.GenerateEd25519KeyProvider(), w.newKeys, nil)
}

// signRotationBeforeIssuance moves ts a second before the ISSUANCE's.
func (w *world) signRotationBeforeIssuance(ctx context.Context) error {
	if w.prepared == nil {
		return errors.New("the runner holds no ISSUANCE: the scenario activates the agent first")
	}
	event, _, err := w.checkPrepared("the ISSUANCE the runner holds", w.prepared)
	if err != nil {
		return err
	}
	return w.submitRotation(ctx, w.agent.fqdn, w.agent.keys, w.newKeys, func(e *dnsidlog.LogEvent) {
		e.Timestamp = event.Timestamp.Add(-time.Second)
	})
}

func (w *world) signRotationInFuture(ctx context.Context) error {
	return w.submitRotation(ctx, w.agent.fqdn, w.agent.keys, w.newKeys, func(e *dnsidlog.LogEvent) {
		e.Timestamp = time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	})
}

// signRotationSpaced signs the rotation and adds a space after its first
// brace, which leaves the signed bytes alone and the entry not canonical.
func (w *world) signRotationSpaced(ctx context.Context) error {
	entry, err := w.signRotation(w.rotation, w.agent.keys, w.newKeys, nil)
	if err != nil {
		return err
	}
	if !bytes.HasPrefix(entry, []byte("{")) {
		return errors.New("the signed rotation does not start with a brace")
	}
	w.entry = append([]byte("{ "), entry[1:]...)
	return w.submit(ctx, w.entry)
}

// hasPreparedSecondRotation prepares a rotation to a third key from the
// same head and keeps it apart from the first.
func (w *world) hasPreparedSecondRotation(ctx context.Context) error {
	firstKeys, first := w.newKeys, w.rotation
	defer func() { w.newKeys, w.rotation = firstKeys, first }()
	if err := w.holdNewKey(); err != nil {
		return err
	}
	if err := w.hasPreparedRotation(ctx); err != nil {
		return err
	}
	w.secondKeys, w.secondRotation = w.newKeys, w.rotation
	return nil
}

func (w *world) signSecondRotationAndSubmit(ctx context.Context) error {
	if w.secondRotation == nil {
		return errors.New("the runner holds no second rotation: the scenario prepares one first")
	}
	entry, err := w.signRotation(w.secondRotation, w.agent.keys, w.secondKeys, nil)
	if err != nil {
		return err
	}
	w.entry = entry
	return w.submit(ctx, entry)
}

// headNamesRotation is the Then that the status kept names, as
// chain_head.event_id, the logical event ID of the rotation submitted.
func (w *world) headNamesRotation() error {
	if err := w.answers(http.StatusOK); err != nil {
		return err
	}
	client, err := c2sptlog.New(w.issuanceLR)
	if err != nil {
		return fmt.Errorf("the log reference %q: %w", w.issuanceLR, err)
	}
	prepared, err := client.ParsePreparedEvent(w.entry)
	if err != nil {
		return fmt.Errorf("parsing the rotation the runner submitted: %w", err)
	}
	want := c2sptlog.EventID(prepared.SignedBytes())
	if got, _ := w.field("chain_head.event_id"); got != want {
		return fmt.Errorf("%s returned chain_head.event_id %v, want the rotation's event ID %s", w.what, got, want)
	}
	return nil
}

// streamHoldsRotation is the Then, after headIsLastEntry read the
// stream, that it holds the ISSUANCE and then the rotation's exact bytes,
// naming the new key.
func (w *world) streamHoldsRotation() error {
	if err := w.verifiedHistory(); err != nil {
		return err
	}
	if len(w.events) != 2 || w.events[0].Type != dnsidlog.LogEventIssuance || w.events[1].Type != dnsidlog.LogEventKeyRotation {
		return fmt.Errorf("the stream under %s holds %s for %s, want ISSUANCE then KEY_ROTATION", w.tlog.LogPrefix, eventTypes(w.events), w.fqdn)
	}
	if last := w.history[len(w.history)-1]; !bytes.Equal(last.Entry, w.entry) {
		return fmt.Errorf("the KEY_ROTATION at index %d under %s is not the entry the runner submitted", last.Index, w.tlog.LogPrefix)
	}
	next, err := jwkThumbprint(w.newKeys)
	if err != nil {
		return err
	}
	if got := w.events[1].NewOperationalThumbprint; got != next {
		return fmt.Errorf("the KEY_ROTATION under %s names new_thumb %s, want the new key's %s", w.tlog.LogPrefix, got, next)
	}
	return nil
}

// answersNewKeyJWKS checks the operational key document as
// answersSingleKeyJWKS reads it and that its one key is the new key.
func (w *world) answersNewKeyJWKS(want int) error {
	_, got, err := w.answersSingleKeyJWKS(want)
	if err != nil {
		return err
	}
	next, err := jwkThumbprint(w.newKeys)
	if err != nil {
		return err
	}
	if got != next {
		return fmt.Errorf("%s returned a key with thumbprint %s, want the new key's %s", w.what, got, next)
	}
	return nil
}
