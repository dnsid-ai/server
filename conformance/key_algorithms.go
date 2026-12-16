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
	"errors"
	"fmt"
	"net/http"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
)

// The key-algorithms feature's steps: an agent whose operational keys
// change algorithm, verified by dnsid-go after each change.

// generateKeys is a key provider holding a fresh key of the JOSE
// algorithm alg, EdDSA or ES256.
func generateKeys(alg string) (*dnsid.LocalKeyProvider, error) {
	switch dnsid.JoseAlg(alg) {
	case dnsid.JoseAlgEdDSA:
		return dnsid.GenerateEd25519KeyProvider(), nil
	case dnsid.JoseAlgES256:
		return dnsid.GenerateES256KeyProvider(), nil
	default:
		return nil, fmt.Errorf("the runner generates no %s keys", alg)
	}
}

// freshKeyOf is freshKey with a key of the algorithm alg.
func (w *world) freshKeyOf(alg string) error {
	keys, err := generateKeys(alg)
	if err != nil {
		return err
	}
	w.agent = &agent{keys: keys}
	w.operational, err = w.agent.thumbprint()
	return err
}

// rotateThroughEvents generates a key of the algorithm alg, prepares the
// rotation to it, signs it with both keys, submits it and reads the
// status until the rotation is its chain head. The new key is then the
// agent's.
func (w *world) rotateThroughEvents(ctx context.Context, alg string) error {
	keys, err := generateKeys(alg)
	if err != nil {
		return err
	}
	w.newKeys = keys
	if err := w.prepareRotation(ctx); err != nil {
		return err
	}
	if err := w.answers(http.StatusOK); err != nil {
		return err
	}
	w.rotation = bytes.Clone(w.raw)
	if err := w.signRotationAndSubmit(ctx); err != nil {
		return err
	}
	if err := w.answersQueued(http.StatusAccepted); err != nil {
		return err
	}
	client, err := c2sptlog.New(w.issuanceLR)
	if err != nil {
		return fmt.Errorf("the log reference %q: %w", w.issuanceLR, err)
	}
	submitted, err := client.ParsePreparedEvent(w.entry)
	if err != nil {
		return fmt.Errorf("parsing the rotation the runner submitted: %w", err)
	}
	if err := w.readStatusUntil(ctx, "chain_head.event_id", c2sptlog.EventID(submitted.SignedBytes())); err != nil {
		return err
	}
	w.agent.keys, w.newKeys = w.newKeys, nil
	return nil
}

// sdkVerifiesHeldKey is the Then that dnsid-go verifies the agent from
// fresh DNS, documents and log evidence, once the nameserver serves its
// record as resumeWithSDK waits for it, and that the operational key it
// verified is exactly the key the runner holds, of the algorithm alg.
func (w *world) sdkVerifiesHeldKey(ctx context.Context, alg string) error {
	wait, cancel := context.WithTimeout(ctx, headWithin)
	defer cancel()
	if rec := TargetFrom(ctx).ResolveRecord(wait, w.agent.fqdn); rec.Err != nil {
		return rec.Err
	}
	lr, err := w.publishedURL(ctx, "record.lr")
	if err != nil {
		return err
	}
	if err := w.fetchPolicyAndCheckpointFor(ctx, lr); err != nil {
		return err
	}
	verified, err := w.VerifyLocalPublication(ctx)
	if err != nil {
		return fmt.Errorf("dnsid-go does not verify %s: %w", w.agent.fqdn, err)
	}
	if verified.KeySet() == nil {
		return errors.New("dnsid-go verified the agent with no operational key")
	}
	keys := verified.KeySet().SigningKeys()
	if len(keys) != 1 {
		return fmt.Errorf("dnsid-go verified %d operational keys for %s, want exactly one", len(keys), w.agent.fqdn)
	}
	if got, ok := keys[0].Raw().Algorithm(); !ok || got.String() != alg {
		return fmt.Errorf("dnsid-go verified an operational key with alg %v, want %s", got, alg)
	}
	got, err := keys[0].Thumbprint()
	if err != nil {
		return fmt.Errorf("the verified operational key's thumbprint: %w", err)
	}
	held, err := w.agent.thumbprint()
	if err != nil {
		return err
	}
	if got != held {
		return fmt.Errorf("dnsid-go verified the operational key %s, want the key the agent holds, %s", got, held)
	}
	return nil
}
