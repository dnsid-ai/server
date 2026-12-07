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
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"

	"github.com/cucumber/godog"
	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/lestrrat-go/jwx/v3/jwk"
)

// The key-rotation feature's steps: the runner rotates the agent's key
// with dnsid-go's managed rotation, as an operator's client does, and
// checks what a relying party sees afterwards.

// rotationPayload is what the agent signs with its new key.
var rotationPayload = []byte("dnsid conformance: signed with the rotated key")

func (w *world) hasResolver(ctx context.Context) error {
	if TargetFrom(ctx).Resolver == "" {
		return fmt.Errorf("%w: managed key rotation needs --resolver to verify publication", godog.ErrSkip)
	}
	return nil
}

// sdkRegistry is dnsid-go's /v2 registry client on the target's base URL.
// dnsid-go reaches /v2 off loopback only over HTTPS and with a token, so
// the scenario skips a target it cannot reach.
func sdkRegistry(ctx context.Context) (*dnsid.HTTPRegistryClient, error) {
	target := TargetFrom(ctx)
	if target.BaseURL == "" {
		return nil, errors.New("the scenario needs --base-url")
	}
	client, err := dnsid.NewRegistryClientWithOptions(target.BaseURL, dnsid.WithRegistryAPI(dnsid.RegistryAPIV2), dnsid.WithRegistryHTTPClient(target.client()), dnsid.WithAuthToken(target.Token))
	var refused *dnsid.ArgumentError
	if errors.As(err, &refused) {
		return nil, fmt.Errorf("%w: dnsid-go cannot reach %s: %w", godog.ErrSkip, target.BaseURL, err)
	}
	if err != nil {
		return nil, err
	}
	if target.Token == "" && !loopback(target.BaseURL) {
		return nil, fmt.Errorf("%w: dnsid-go calls /v2 off loopback only with --token", godog.ErrSkip)
	}
	return client, nil
}

// loopback reports whether rawURL's host is localhost or a loopback IP.
func loopback(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	ip := net.ParseIP(u.Hostname())
	return u.Hostname() == "localhost" || ip != nil && ip.IsLoopback()
}

// VerifyLocalPublication verifies fresh DNS, documents and log evidence before
// dnsid-go activates the rotated key.
func (w *world) VerifyLocalPublication(ctx context.Context) (*dnsid.VerifiedDomain, error) {
	source, _, err := w.scannerOver(ctx)
	if err != nil {
		return nil, err
	}
	logs := dnsidlog.NewLogRegistry()
	if err := c2sptlog.Register(logs, c2sptlog.WithSource(source), c2sptlog.WithPolicy(w.verifyingPolicy())); err != nil {
		return nil, err
	}
	target := TargetFrom(ctx)
	manager, err := dnsid.NewIdentityManager(dnsid.Config{
		Transport: dnsid.TransportConfig{DNSServer: target.Resolver},
	}, nil, dnsid.WithHTTPSFetcher(target), dnsid.WithLogRegistry(logs))
	if err != nil {
		return nil, err
	}
	return manager.RefreshDomain(ctx, w.agent.fqdn, dnsid.VerifyDomainOpts{})
}

// keepRotation is the in-memory store dnsid-go persists the rotation to.
func (w *world) keepRotation(_ context.Context, state *c2sptlog.ManagedKeyRotationState) error {
	w.managed = state
	return nil
}

// signingPaused is the application-signing controller: the runner signs
// nothing else while it rotates.
func signingPaused(context.Context, bool) error { return nil }

// rotateWithSDK reads the policy and the checkpoint for the stream the
// status names and gives dnsid-go a client verifying that stream, as
// readStream builds one, to learn the key it signs as the previous one.
// dnsid-go generates the new key inside the agent's provider.
func (w *world) rotateWithSDK(ctx context.Context) error {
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
	client, err := c2sptlog.New(w.tlog.String(), c2sptlog.WithSource(source), c2sptlog.WithPolicy(w.verifyingPolicy()))
	if err != nil {
		return fmt.Errorf("the record.lr %q: %w", lr, err)
	}
	registry, err := sdkRegistry(ctx)
	if err != nil {
		return err
	}
	_, err = c2sptlog.RotateManagedOperationalKey(ctx, c2sptlog.ManagedKeyRotationOptions{
		Domain:             w.agent.fqdn,
		Client:             client,
		KeyProvider:        w.agent.keys,
		RegistryClient:     registry,
		IdempotencyKey:     "conformance-key-rotation-" + w.agent.fqdn,
		Publication:        w,
		Store:              c2sptlog.ManagedKeyRotationStoreFunc(w.keepRotation),
		ApplicationSigning: c2sptlog.ApplicationSigningControllerFunc(signingPaused),
	})
	if err != nil {
		return fmt.Errorf("dnsid-go could not rotate the key of %s: %w", w.agent.fqdn, err)
	}
	return nil
}

// resumeWithSDK waits for the agent's record, then resumes the saved rotation.
// Verification and activation failures are returned without retrying.
func (w *world) resumeWithSDK(ctx context.Context) error {
	if w.managed == nil {
		return errors.New("the runner holds no rotation: the scenario rotates the key with dnsid-go first")
	}
	registry, err := sdkRegistry(ctx)
	if err != nil {
		return err
	}
	wait, cancel := context.WithTimeout(ctx, headWithin)
	defer cancel()
	if rec := TargetFrom(ctx).ResolveRecord(wait, w.agent.fqdn); rec.Err != nil {
		return rec.Err
	}
	_, err = c2sptlog.ResumeManagedOperationalKeyRotation(ctx, c2sptlog.ResumeManagedKeyRotationOptions{
		KeyProvider:        w.agent.keys,
		RegistryClient:     registry,
		Rotation:           w.managed,
		Publication:        w,
		Store:              c2sptlog.ManagedKeyRotationStoreFunc(w.keepRotation),
		ApplicationSigning: c2sptlog.ApplicationSigningControllerFunc(signingPaused),
	})
	if err != nil {
		return fmt.Errorf("dnsid-go could not resume the rotation of %s: %w", w.agent.fqdn, err)
	}
	return nil
}

// activeKid is the kid of the agent's active key in its provider.
func (w *world) activeKid() string {
	key := w.agent.keys.JWK()
	if key == nil {
		return ""
	}
	kid, _ := key.KeyID()
	return kid
}

// holdsRotationSubmitting is the Then that dnsid-go persisted the
// rotation as submitting and kept the previous key active.
func (w *world) holdsRotationSubmitting() error {
	state := w.managed
	switch {
	case state == nil || state.Submission == nil:
		return errors.New("dnsid-go persisted no submitted rotation")
	case state.Submission.State != dnsid.SubmissionStateSubmitting:
		return fmt.Errorf("dnsid-go holds the rotation as %s, want submitting", state.Submission.State)
	case state.Activated:
		return errors.New("dnsid-go activated the new key before the registry accepted the rotation")
	case w.activeKid() != state.PreviousKid:
		return fmt.Errorf("the agent's active key is %q, want the key it held, %q", w.activeKid(), state.PreviousKid)
	}
	return nil
}

// holdsRotationAccepted is the Then that dnsid-go took the accepted
// answer, naming the new key at the index of the chain head the status
// last showed, made the new key active and dropped the previous one. The
// new key is then the one answersNewKeyJWKS expects.
func (w *world) holdsRotationAccepted() error {
	state := w.managed
	if state == nil || state.Submission == nil {
		return errors.New("dnsid-go persisted no submitted rotation")
	}
	head, _ := w.field("chain_head.index")
	index, ok := head.(float64)
	if !ok {
		return fmt.Errorf("%s returned no chain_head.index", w.what)
	}
	switch got := state.Submission; {
	case got.State != dnsid.SubmissionStateAccepted || !state.Activated:
		return fmt.Errorf("dnsid-go holds the rotation as %s, activated %t, want accepted and activated", got.State, state.Activated)
	case got.KeyID != state.NewKid:
		return fmt.Errorf("the registry accepted the rotation with key_id %q, want the new key's kid %q", got.KeyID, state.NewKid)
	case got.Index == nil || float64(*got.Index) != index:
		return fmt.Errorf("the registry accepted the rotation at index %v, want the chain head's %v", got.Index, index)
	case w.activeKid() != state.NewKid:
		return fmt.Errorf("the agent's active key is %q, want the new key %q", w.activeKid(), state.NewKid)
	case slices.Contains(w.agent.keys.ListKeyIds(), state.PreviousKid):
		return fmt.Errorf("the agent's provider still holds the previous key %q", state.PreviousKid)
	}
	w.newKeys = w.agent.keys
	return nil
}

// signedPayloadVerifies is the Then that a payload the agent's provider
// signs with its active key verifies against the key the operational
// key document served, which the step before checked.
func (w *world) signedPayloadVerifies() error {
	served, _, err := w.answersSingleKeyJWKS(http.StatusOK)
	if err != nil {
		return err
	}
	var pub ed25519.PublicKey
	if err := jwk.Export(served.Raw(), &pub); err != nil {
		return fmt.Errorf("%s returned a key that is not Ed25519: %w", w.what, err)
	}
	sig, err := w.agent.keys.Sign(rotationPayload)
	if err != nil {
		return fmt.Errorf("signing with the agent's active key: %w", err)
	}
	if sig.Kid != served.Kid() {
		return fmt.Errorf("the agent signed with kid %q, want the served key's %q", sig.Kid, served.Kid())
	}
	if !ed25519.Verify(pub, rotationPayload, sig.Signature) {
		return fmt.Errorf("a payload the agent signed does not verify against the key %s returned", w.what)
	}
	return nil
}

// historyEndsInRotation is the Then that the stream readStream read
// verifies as the ISSUANCE and then a KEY_ROTATION from its key to the
// agent's active key, which the operational key document served.
func (w *world) historyEndsInRotation() error {
	if err := w.verifiedHistory(); err != nil {
		return err
	}
	if len(w.events) != 2 || w.events[0].Type != dnsidlog.LogEventIssuance || w.events[1].Type != dnsidlog.LogEventKeyRotation {
		return fmt.Errorf("the stream under %s holds %s for %s, want ISSUANCE then KEY_ROTATION", w.tlog.LogPrefix, eventTypes(w.events), w.fqdn)
	}
	active, err := jwkThumbprint(w.agent.keys)
	if err != nil {
		return err
	}
	issued, rotated := w.events[0], w.events[1]
	if rotated.PreviousOperationalThumbprint != issued.InitialOperationalThumbprint {
		return fmt.Errorf("the KEY_ROTATION under %s names prev_thumb %s, want the ISSUANCE's key %s", w.tlog.LogPrefix, rotated.PreviousOperationalThumbprint, issued.InitialOperationalThumbprint)
	}
	if rotated.NewOperationalThumbprint != active {
		return fmt.Errorf("the KEY_ROTATION under %s names new_thumb %s, want the served key's %s", w.tlog.LogPrefix, rotated.NewOperationalThumbprint, active)
	}
	return nil
}
