package scenarios

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"

	"github.com/dnsid-ai/server/conformance"
)

// eventKeyRotation is the draft's name for the event a registry records
// when an agent rotates its operational key.
const eventKeyRotation = "KEY_ROTATION"

// keyRotation rotates an agent's operational key the way dnsid-go's
// managed rotation does and checks what a relying party then sees. The
// registry prepares a KEY_ROTATION naming the current key and carrying
// the new one, and the agent signs it with both keys and submits it.
// After that the JWKS on the agent's name serves exactly the new key, the
// agent is still ACTIVE, the history records a KEY_ROTATION and the log
// holds the entry chained to the ISSUANCE. A rotation naming a key that
// is not the current one, a rotation to the current key, an agent that
// has not answered its challenge and an unknown agent are refused.
func keyRotation() *conformance.Scenario {
	var (
		a, unverified   *agent
		oldKid, newKid  string
		prepared        *c2sptlog.PreparedEvent
		entry           []byte
		rotationRequest = func(previous string, key any) []byte {
			body, _ := json.Marshal(map[string]any{"previous_key_id": previous, "public_key": key})
			return body
		}
	)
	return &conformance.Scenario{
		ID:    "key-rotation",
		Suite: conformance.SuiteLifecycle,
		Tags:  []string{conformance.TagRequired},
		Steps: []conformance.Step{
			{
				Name: "register",
				Run: func(ctx context.Context, t *conformance.Target) error {
					var err error
					if a, err = newAgent(); err != nil {
						return err
					}
					return a.register(ctx, t)
				},
			},
			{
				Name: "answer-challenge",
				Run: func(ctx context.Context, t *conformance.Target) error {
					if err := a.answerChallenge(ctx, t); err != nil {
						return err
					}
					return a.expectReady(ctx, t)
				},
			},
			{
				Name: "log-issuance",
				Run: func(ctx context.Context, t *conformance.Target) error {
					_, _, err := a.logIssuance(ctx, t)
					return err
				},
			},
			{
				Name: "prepare-rotation",
				Run: func(ctx context.Context, t *conformance.Target) error {
					var err error
					oldKid, _ = a.keys.JWK().KeyID()
					if newKid, err = a.keys.GenerateKey(dnsid.JoseAlgEdDSA); err != nil {
						return fmt.Errorf("generating the new key: %w", err)
					}
					if prepared, _, err = a.prepare(ctx, t, "/tlog/key-rotation/prepare", rotationRequest(oldKid, a.keys.JWK(newKid))); err != nil {
						return err
					}
					event, err := prepared.Event()
					if err != nil {
						return err
					}
					newKuKid, _ := event.NewOperationalPublicKey.KeyID()
					switch {
					case event.Type != dnsidlog.LogEventKeyRotation:
						return fmt.Errorf("the prepared entry is a %s, want KEY_ROTATION", event.Type)
					case event.Domain != a.domain:
						return fmt.Errorf("the prepared KEY_ROTATION is for %q, want %q", event.Domain, a.domain)
					case event.PreviousOperationalThumbprint != oldKid:
						return fmt.Errorf("the prepared KEY_ROTATION names prev_thumb %q, want the current key %q", event.PreviousOperationalThumbprint, oldKid)
					case event.NewOperationalThumbprint != newKid || newKuKid != newKid:
						return fmt.Errorf("the prepared KEY_ROTATION carries new_thumb %q and new_ku %q, want the new key %q", event.NewOperationalThumbprint, newKuKid, newKid)
					case event.PreviousOperationalSignature != "" || event.NewOperationalSignature != "" || event.InitialEntitySignature != "":
						return errors.New("the prepared KEY_ROTATION already carries a signature; both are the agent's to make")
					}
					return nil
				},
			},
			{
				Name: "sign-and-submit",
				Run: func(ctx context.Context, t *conformance.Target) error {
					ref, err := a.logRef(ctx, t)
					if err != nil {
						return err
					}
					// dnsid-go signs a rotation only after reading the
					// stream's current key from the log, so the signer is
					// the verifying client, as in the SDK's managed rotation.
					client, err := verifyingClient(ctx, t, ref)
					if err != nil {
						return err
					}
					signed, err := client.SignPreparedEvent(ctx, prepared, c2sptlog.SignerPreviousOperational, a.keys)
					if err != nil {
						return fmt.Errorf("signing the rotation with the current key: %w", err)
					}
					if signed, err = client.SignPreparedEventWithKey(ctx, signed, c2sptlog.SignerNewOperational, a.keys, newKid); err != nil {
						return fmt.Errorf("signing the rotation with the new key: %w", err)
					}
					if entry, err = client.PreparedEntryBytes(ctx, signed); err != nil {
						return fmt.Errorf("dnsid-go refuses the signed rotation: %w", err)
					}
					result, err := a.submit(ctx, t, entry)
					if err != nil {
						return err
					}
					if err := a.expectAccepted(ctx, t, result, entry); err != nil {
						return err
					}
					if result.KeyID != "" && result.KeyID != newKid {
						return fmt.Errorf("submission key_id = %q, want the new key %q", result.KeyID, newKid)
					}
					return a.keys.Activate(newKid)
				},
			},
			{
				Name: "jwks-serves-new-key",
				Run: func(ctx context.Context, t *conformance.Target) error {
					ku, err := a.kuURL(ctx, t)
					if err != nil {
						return err
					}
					set, err := fetchKeySet(ctx, t, ku.String())
					if err != nil {
						return err
					}
					key, err := set.CurrentOperationalSigningKey(dnsid.DefaultPublishProfile)
					if err != nil {
						return fmt.Errorf("the JWKS at %s does not serve one current operational key after the rotation: %w", ku, err)
					}
					thumb, err := key.Thumbprint()
					if err != nil {
						return err
					}
					if thumb != newKid {
						return fmt.Errorf("the JWKS at %s serves key %s, want the new key %s", ku, thumb, newKid)
					}
					return nil
				},
			},
			{
				Name: "status-active",
				Run: func(ctx context.Context, t *conformance.Target) error {
					return a.expectReady(ctx, t)
				},
			},
			{
				Name: "events-key-rotation",
				Run: func(ctx context.Context, t *conformance.Target) error {
					page, err := a.events(ctx, t, 1, "")
					if err != nil {
						return err
					}
					if len(page.Events) != 1 || page.Events[0].EventType != eventKeyRotation {
						return fmt.Errorf("GET %s: newest event = %+v, want %s", a.path("/events"), page.Events, eventKeyRotation)
					}
					return nil
				},
			},
			{
				Name: "log-rotation-entry",
				Run: func(ctx context.Context, t *conformance.Target) error {
					ref, err := a.logRef(ctx, t)
					if err != nil {
						return err
					}
					entries, err := streamEntries(ctx, t, ref)
					if err != nil {
						return err
					}
					if len(entries) != 2 {
						return fmt.Errorf("the log holds %d entries of stream %s, want the ISSUANCE and the KEY_ROTATION", len(entries), ref.StreamID)
					}
					event, err := streamEvent(ref, entries[1], a.domain, dnsidlog.LogEventKeyRotation)
					if err != nil {
						return err
					}
					if event.NewOperationalThumbprint != newKid || event.PreviousOperationalThumbprint != oldKid {
						return fmt.Errorf("the KEY_ROTATION in the log rotates %s to %s, want %s to %s", event.PreviousOperationalThumbprint, event.NewOperationalThumbprint, oldKid, newKid)
					}
					history, err := verifiedHistory(ctx, t, ref, a.domain)
					if err != nil {
						return err
					}
					if len(history) != 2 || history[1].Type != dnsidlog.LogEventKeyRotation || history[1].NewOperationalThumbprint != newKid {
						return fmt.Errorf("dnsid-go's verified history of %s has %d events and does not end with the rotation to %s: the entry does not verify or does not chain to the ISSUANCE", a.domain, len(history), newKid)
					}
					return nil
				},
			},
			{
				Name: "old-key-refused",
				Run: func(ctx context.Context, t *conformance.Target) error {
					another, err := a.keys.GenerateKey(dnsid.JoseAlgEdDSA)
					if err != nil {
						return err
					}
					_, _, err = a.prepare(ctx, t, "/tlog/key-rotation/prepare", rotationRequest(oldKid, a.keys.JWK(another)))
					return expectAPIError(err, "POST "+a.path("/tlog/key-rotation/prepare")+" naming the rotated-out key as previous", http.StatusConflict, "")
				},
			},
			{
				Name: "same-key-refused",
				Run: func(ctx context.Context, t *conformance.Target) error {
					_, _, err := a.prepare(ctx, t, "/tlog/key-rotation/prepare", rotationRequest(newKid, a.keys.JWK(newKid)))
					return expectAPIError(err, "POST "+a.path("/tlog/key-rotation/prepare")+" to the current key", http.StatusBadRequest, "")
				},
			},
			{
				Name: "unverified-agent-refused",
				Run: func(ctx context.Context, t *conformance.Target) error {
					var err error
					if unverified, err = newAgent(); err != nil {
						return err
					}
					if err := unverified.register(ctx, t); err != nil {
						return err
					}
					kid, _ := unverified.keys.JWK().KeyID()
					another, err := unverified.keys.GenerateKey(dnsid.JoseAlgEdDSA)
					if err != nil {
						return err
					}
					_, _, err = unverified.prepare(ctx, t, "/tlog/key-rotation/prepare", rotationRequest(kid, unverified.keys.JWK(another)))
					return expectAPIError(err, "POST "+unverified.path("/tlog/key-rotation/prepare")+" before the challenge is answered", http.StatusConflict, "")
				},
			},
			{
				Name: "unknown-agent",
				Run: func(ctx context.Context, t *conformance.Target) error {
					path := unknownAgentPath("/tlog/key-rotation/prepare")
					_, _, _, err := requestBytes(ctx, t, http.MethodPost, path, rotationRequest(newKid, a.keys.JWK(newKid)), "conformance-unknown")
					return expectAPIError(err, "POST "+path, http.StatusNotFound, "")
				},
			},
		},
	}
}
