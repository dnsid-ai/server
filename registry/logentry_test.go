package registry_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"

	"github.com/dnsid-ai/server/registry"
)

// sdkAgent is an agent as dnsid-go runs one: a key provider that signs
// the challenge and countersigns the log entries.
type sdkAgent struct {
	keys  *dnsid.LocalKeyProvider
	agent *registry.Agent
}

// newSDKRegistry is a registry with a fixed clock and the test zone.
func newSDKRegistry(t *testing.T) *registry.Registry {
	t.Helper()
	now := time.Date(2026, 10, 15, 9, 0, 0, 0, time.UTC)
	return &registry.Registry{
		Zone:    "agents.example.test",
		Entity:  "example.test",
		Hosting: registry.Hosting{BaseURL: "https://registry.example"},
		Now:     func() time.Time { return now },
	}
}

// registerSDKAgent registers an agent with a dnsid-go key and, when
// activate is set, answers its challenge the way the SDK does.
func registerSDKAgent(t *testing.T, r *registry.Registry, name string, activate bool) *sdkAgent {
	t.Helper()
	keys := dnsid.GenerateEd25519KeyProvider()
	raw, err := json.Marshal(keys.JWK())
	if err != nil {
		t.Fatal(err)
	}
	agent, challenge, err := r.Register(t.Context(), registry.Registration{Name: name, OperationalKey: raw})
	if err != nil {
		t.Fatal(err)
	}
	if activate {
		sig, err := keys.Sign([]byte(challenge.Nonce))
		if err != nil {
			t.Fatal(err)
		}
		if agent, err = r.AnswerChallenge(t.Context(), agent.FQDN, challenge.Nonce, sig.Signature); err != nil {
			t.Fatal(err)
		}
	}
	return &sdkAgent{keys: keys, agent: agent}
}

// countersign does the agent's half of the ISSUANCE through dnsid-go:
// parse the prepared entry against the lr, add the operational
// countersignature and produce the exact entry bytes to submit.
func (a *sdkAgent) countersign(t *testing.T, r *registry.Registry, prepared []byte) []byte {
	t.Helper()
	lr, err := r.LogRef(a.agent)
	if err != nil {
		t.Fatal(err)
	}
	client, err := c2sptlog.New(lr)
	if err != nil {
		t.Fatal(err)
	}
	event, err := client.ParsePreparedEvent(prepared)
	if err != nil {
		t.Fatalf("dnsid-go refuses the prepared entry: %v", err)
	}
	event, err = client.SignPreparedEvent(t.Context(), event, c2sptlog.SignerOperationalCountersignature, a.keys)
	if err != nil {
		t.Fatalf("countersigning: %v", err)
	}
	entry, err := client.PreparedEntryBytes(t.Context(), event)
	if err != nil {
		t.Fatalf("dnsid-go refuses the countersigned entry: %v", err)
	}
	return entry
}

func TestIssuanceEntry(t *testing.T) {
	r := newSDKRegistry(t)
	alice := registerSDKAgent(t, r, "alice", true)
	prepared, err := r.PrepareIssuance(alice.agent)
	if err != nil {
		t.Fatalf("PrepareIssuance: %v", err)
	}

	// What the agent sees: an ISSUANCE for its name and stream, naming
	// the entity and both keys, with the entity signature in place.
	lr, _ := r.LogRef(alice.agent)
	client, _ := c2sptlog.New(lr)
	pe, err := client.ParsePreparedEvent(prepared)
	if err != nil {
		t.Fatalf("dnsid-go refuses the prepared entry: %v", err)
	}
	event, err := pe.Event()
	if err != nil {
		t.Fatal(err)
	}
	entityKid, _ := r.EntityKeyID()
	ekKid, _ := event.InitialEntityPublicKey.KeyID()
	kuKid, _ := event.InitialOperationalPublicKey.KeyID()
	agentKid, _ := alice.keys.JWK().KeyID()
	switch {
	case event.Type != dnsidlog.LogEventIssuance:
		t.Fatalf("type = %s", event.Type)
	case event.Domain != alice.agent.FQDN:
		t.Fatalf("fqdn = %s", event.Domain)
	case event.GovernanceID != "example.test":
		t.Fatalf("gi = %s", event.GovernanceID)
	case ekKid != entityKid:
		t.Fatalf("ek kid = %s, want the entity key %s", ekKid, entityKid)
	case kuKid != agentKid:
		t.Fatalf("ku kid = %s, want the agent's key %s", kuKid, agentKid)
	case event.InitialEntityKid != entityKid || event.InitialEntitySignature == "":
		t.Fatalf("entity signature = %q by %q", event.InitialEntitySignature, event.InitialEntityKid)
	case event.InitialOperationalSignature != "":
		t.Fatal("the prepared entry already carries a countersignature")
	case !event.Timestamp.Equal(r.Now()):
		t.Fatalf("ts = %s, want %s", event.Timestamp, r.Now())
	}
	if _, err := client.PreparedEntryBytes(t.Context(), pe); err == nil {
		t.Fatal("dnsid-go accepts the entry without the countersignature")
	}

	entry := alice.countersign(t, r, prepared)
	head, err := r.VerifyIssuance(t.Context(), alice.agent, entry)
	if err != nil {
		t.Fatalf("VerifyIssuance: %v", err)
	}
	if head.Seq != 1 || head.Index != 0 || head.EventID != pe.EventID() || head.EntryHash != registry.EntryHash(entry) {
		t.Fatalf("head = %+v", head)
	}
	if !head.Holds(entry) || (registry.LogHead{EntryHash: head.EntryHash}).Holds(entry) || head.Holds(prepared) {
		t.Fatal("Holds does not match the entry by hash and seq")
	}

	head.Index = 7
	agent, err := r.RecordLogEntry(t.Context(), "ALICE.agents.example.test.", head)
	if err != nil {
		t.Fatalf("RecordLogEntry: %v", err)
	}
	if agent.LogHead != head {
		t.Fatalf("LogHead = %+v, want %+v", agent.LogHead, head)
	}
	stored, _, err := r.Lookup(t.Context(), alice.agent.FQDN)
	if err != nil || stored.LogHead != head {
		t.Fatalf("stored LogHead = %+v, %v", stored.LogHead, err)
	}
	if !stored.LogHead.Holds(entry) {
		t.Fatal("the stored head does not hold the entry")
	}

	t.Run("stream already issued", func(t *testing.T) {
		if _, err := r.PrepareIssuance(stored); !errors.Is(err, registry.ErrLogPosition) {
			t.Fatalf("PrepareIssuance again = %v, want ErrLogPosition", err)
		}
		if _, err := r.VerifyIssuance(t.Context(), stored, entry); !errors.Is(err, registry.ErrLogPosition) {
			t.Fatalf("VerifyIssuance again = %v, want ErrLogPosition", err)
		}
		if _, err := r.RecordLogEntry(t.Context(), stored.FQDN, head); !errors.Is(err, registry.ErrLogPosition) {
			t.Fatalf("RecordLogEntry again = %v, want ErrLogPosition", err)
		}
	})
}

func TestIssuanceEntryRefused(t *testing.T) {
	r := newSDKRegistry(t)
	alice := registerSDKAgent(t, r, "alice", true)
	bob := registerSDKAgent(t, r, "bob", true)
	carol := registerSDKAgent(t, r, "carol", false)
	prepared, err := r.PrepareIssuance(alice.agent)
	if err != nil {
		t.Fatal(err)
	}
	entry := alice.countersign(t, r, prepared)

	// withSig returns the prepared entry with an op signature made by
	// the given provider, bypassing dnsid-go's own key check.
	withSig := func(t *testing.T, keys *dnsid.LocalKeyProvider) []byte {
		t.Helper()
		var envelope map[string]any
		if err := json.Unmarshal(prepared, &envelope); err != nil {
			t.Fatal(err)
		}
		lr, _ := r.LogRef(alice.agent)
		client, _ := c2sptlog.New(lr)
		pe, err := client.ParsePreparedEvent(prepared)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := keys.Sign(pe.SignedBytes())
		if err != nil {
			t.Fatal(err)
		}
		kid, _ := keys.JWK().KeyID()
		sigs := envelope["sigs"].(map[string]any)
		sigs["op"] = map[string]any{"kid": kid, "sig": base64.RawURLEncoding.EncodeToString(sig.Signature)}
		// Canonical form: dnsid-go re-encodes through the same JCS rules
		// when it parses, so a sorted standard encoding suffices here.
		out, err := json.Marshal(envelope)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	tests := []struct {
		name    string
		agent   *registry.Agent
		entry   func(t *testing.T) []byte
		wantErr error
	}{
		{"not active", carol.agent, func(*testing.T) []byte { return entry }, registry.ErrTransition},
		{"another agent's entry", bob.agent, func(*testing.T) []byte { return entry }, registry.ErrLogEntry},
		{"no countersignature", alice.agent, func(*testing.T) []byte { return prepared }, registry.ErrSignatureInvalid},
		{"countersigned by another key", alice.agent, func(t *testing.T) []byte { return withSig(t, bob.keys) }, registry.ErrSignatureInvalid},
		{"wrong kid on a good signature", alice.agent, func(t *testing.T) []byte {
			return []byte(strings.Replace(string(entry), `"op":{"kid":"`, `"op":{"kid":"x`, 1))
		}, registry.ErrSignatureInvalid},
		{"timestamp changed breaks the entity signature", alice.agent, func(*testing.T) []byte {
			return []byte(strings.Replace(string(entry), `"ts":`, `"ts":1`, 1))
		}, registry.ErrSignatureInvalid},
		{"entity changed", alice.agent, func(*testing.T) []byte {
			return []byte(strings.Replace(string(entry), `"gi":"example.test"`, `"gi":"other.test"`, 1))
		}, registry.ErrLogEntry},
		{"garbage", alice.agent, func(*testing.T) []byte { return []byte("{") }, registry.ErrLogEntry},
		{"empty", alice.agent, func(*testing.T) []byte { return nil }, registry.ErrLogEntry},
		{"not an issuance", alice.agent, func(*testing.T) []byte {
			return []byte(strings.Replace(string(entry), `"type":"ISSUANCE"`, `"type":"RETIREMENT"`, 1))
		}, registry.ErrLogEntry},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := r.VerifyIssuance(t.Context(), tt.agent, tt.entry(t))
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("VerifyIssuance = %v, want %v", err, tt.wantErr)
			}
		})
	}

	t.Run("prepare refuses a provisioning agent", func(t *testing.T) {
		if _, err := r.PrepareIssuance(carol.agent); !errors.Is(err, registry.ErrTransition) {
			t.Fatalf("PrepareIssuance = %v, want ErrTransition", err)
		}
	})
	t.Run("record skips ahead", func(t *testing.T) {
		if _, err := r.RecordLogEntry(t.Context(), alice.agent.FQDN, registry.LogHead{Seq: 2}); !errors.Is(err, registry.ErrLogPosition) {
			t.Fatalf("RecordLogEntry = %v, want ErrLogPosition", err)
		}
		if _, err := r.RecordLogEntry(t.Context(), "nobody.agents.example.test", registry.LogHead{Seq: 1}); !errors.Is(err, registry.ErrNotFound) {
			t.Fatalf("RecordLogEntry = %v, want ErrNotFound", err)
		}
	})
	t.Run("context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := r.VerifyIssuance(ctx, alice.agent, entry); err == nil {
			t.Fatal("VerifyIssuance with a cancelled context succeeded")
		}
	})
}

// issue logs alice's ISSUANCE through the registry and returns her as the
// store then holds her, with the stream head at seq 1.
func issue(t *testing.T, r *registry.Registry, a *sdkAgent, index uint64) *registry.Agent {
	t.Helper()
	prepared, err := r.PrepareIssuance(a.agent)
	if err != nil {
		t.Fatal(err)
	}
	head, err := r.VerifyIssuance(t.Context(), a.agent, a.countersign(t, r, prepared))
	if err != nil {
		t.Fatal(err)
	}
	head.Index = index
	agent, err := r.RecordLogEntry(t.Context(), a.agent.FQDN, head)
	if err != nil {
		t.Fatal(err)
	}
	return agent
}

func TestLifecycleEntry(t *testing.T) {
	r := newSDKRegistry(t)
	alice := registerSDKAgent(t, r, "alice", true)
	issued := issue(t, r, alice, 3)
	entityKid, _ := r.EntityKeyID()

	for _, tt := range []struct {
		event  *registry.Event
		want   dnsidlog.LogEventType
		reason string
	}{
		{&registry.Event{Type: registry.EventRevocation, Reason: registry.ReasonKeyCompromise, At: r.Now()}, dnsidlog.LogEventRevocation, "keyCompromise"},
		{&registry.Event{Type: registry.EventRetirement, At: r.Now().Add(time.Hour)}, dnsidlog.LogEventRetirement, ""},
	} {
		t.Run(string(tt.event.Type), func(t *testing.T) {
			entry, head, err := r.LifecycleEntry(issued, tt.event)
			if err != nil {
				t.Fatalf("LifecycleEntry: %v", err)
			}
			event, err := c2sptlog.LogEventFromEntry(entry)
			if err != nil {
				t.Fatalf("dnsid-go refuses the entry: %v", err)
			}
			switch {
			case event.Type != tt.want || event.Domain != issued.FQDN || event.Reason != tt.reason:
				t.Fatalf("event = %+v", event)
			case event.InitialEntityKid != entityKid || event.InitialEntitySignature == "":
				t.Fatalf("entity signature = %q by %q", event.InitialEntitySignature, event.InitialEntityKid)
			case !event.Timestamp.Equal(tt.event.At.Truncate(time.Second)):
				t.Fatalf("ts = %s", event.Timestamp)
			}
			var chain struct {
				Seq       uint64 `json:"seq"`
				PrevEvent string `json:"prev_event_id"`
				PrevState string `json:"prev_state_hash"`
			}
			if err := json.Unmarshal(entry, &chain); err != nil {
				t.Fatal(err)
			}
			if chain.Seq != 1 || chain.PrevEvent != issued.LogHead.EventID || chain.PrevState == "" {
				t.Fatalf("chain = %+v, want seq 1 after %s", chain, issued.LogHead.EventID)
			}
			signed, err := c2sptlog.CanonicalFromEntry(entry)
			if err != nil {
				t.Fatal(err)
			}
			if head.Seq != 2 || head.Index != 0 || head.EventID != c2sptlog.EventID(signed) || !head.Holds(entry) {
				t.Fatalf("head = %+v", head)
			}
			// dnsid-go accepts the entry's shape and chain fields for the
			// stream; its signature is verified end to end in server's SDK
			// test, where the whole stream is rebuilt from a real log.
			lr, _ := r.LogRef(issued)
			client, _ := c2sptlog.New(lr)
			if _, err := client.ParsePreparedEvent(entry); err != nil {
				t.Fatalf("dnsid-go refuses the entry for the stream: %v", err)
			}
		})
	}

	t.Run("stream without an issuance", func(t *testing.T) {
		bob := registerSDKAgent(t, r, "bob", true)
		if _, _, err := r.LifecycleEntry(bob.agent, &registry.Event{Type: registry.EventRevocation, Reason: registry.ReasonSuperseded, At: r.Now()}); !errors.Is(err, registry.ErrLogPosition) {
			t.Fatalf("LifecycleEntry = %v, want ErrLogPosition", err)
		}
	})
	t.Run("not a registry-signed event", func(t *testing.T) {
		for _, typ := range []registry.EventType{registry.EventIssuance, registry.EventKeyRotation, registry.EventRegistration} {
			if _, _, err := r.LifecycleEntry(issued, &registry.Event{Type: typ, At: r.Now()}); err == nil || errors.Is(err, registry.ErrLogPosition) {
				t.Fatalf("LifecycleEntry(%s) = %v, want a plain error", typ, err)
			}
		}
	})
}

// rotate does the agent's half of a KEY_ROTATION through dnsid-go: a new
// key in the provider, the prepared entry parsed against the stream,
// signed by the current key and the new one, and the exact bytes.
func (a *sdkAgent) rotate(t *testing.T, r *registry.Registry, agent *registry.Agent) (newKid string, entry []byte) {
	t.Helper()
	newKid, err := a.keys.GenerateKey(dnsid.JoseAlgEdDSA)
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := json.Marshal(a.keys.JWK(newKid))
	if err != nil {
		t.Fatal(err)
	}
	current, _ := a.keys.JWK().KeyID()
	prepared, err := r.PrepareKeyRotation(agent, current, newKey)
	if err != nil {
		t.Fatalf("PrepareKeyRotation: %v", err)
	}
	lr, _ := r.LogRef(agent)
	return newKid, signRotation(t, lr, prepared, a.keys, newKid)
}

func TestKeyRotation(t *testing.T) {
	r := newSDKRegistry(t)
	alice := registerSDKAgent(t, r, "alice", true)
	issued := issue(t, r, alice, 0)
	oldKid, _ := alice.keys.JWK().KeyID()
	newKid, entry := alice.rotate(t, r, issued)

	event, err := c2sptlog.LogEventFromEntry(entry)
	if err != nil {
		t.Fatalf("dnsid-go refuses the signed rotation: %v", err)
	}
	if event.Type != dnsidlog.LogEventKeyRotation || event.PreviousOperationalThumbprint != oldKid || event.NewOperationalThumbprint != newKid || event.Domain != issued.FQDN {
		t.Fatalf("event = %+v", event)
	}
	if event.InitialEntitySignature != "" {
		t.Fatal("the registry signed a KEY_ROTATION; only the two operational keys sign it")
	}

	newKey, head, err := r.VerifyKeyRotation(issued, entry)
	if err != nil {
		t.Fatalf("VerifyKeyRotation: %v", err)
	}
	if thumb, _ := registry.Thumbprint(newKey); thumb != newKid || head.Seq != 2 || !head.Holds(entry) {
		t.Fatalf("newKey %s head %+v", thumb, head)
	}
	head.Index = 5
	rotated, err := r.RotateKey(t.Context(), issued.FQDN, newKey, head, "operator")
	if err != nil {
		t.Fatalf("RotateKey: %v", err)
	}
	if thumb, _ := registry.Thumbprint(rotated.OperationalKey.JWK); thumb != newKid || !rotated.OperationalKey.Since.Equal(r.Now()) {
		t.Fatalf("current key = %+v, want %s since %v", rotated.OperationalKey, newKid, r.Now())
	}
	if len(rotated.KeyHistory) != 1 || !bytes.Equal(rotated.KeyHistory[0].JWK, issued.OperationalKey.JWK) || rotated.State != registry.StateActive || rotated.LogHead != head {
		t.Fatalf("rotated = %+v", rotated)
	}
	events, err := r.Events(t.Context(), issued.FQDN, 0, 1)
	if err != nil || len(events) != 1 || events[0].Type != registry.EventKeyRotation || events[0].From != registry.StateActive || events[0].To != registry.StateActive || events[0].Actor != "operator" {
		t.Fatalf("events = %+v, %v", events, err)
	}
	if err := alice.keys.Activate(newKid); err != nil {
		t.Fatal(err)
	}

	t.Run("the rotation chains and the old key is refused", func(t *testing.T) {
		if _, _, err := r.VerifyKeyRotation(rotated, entry); !errors.Is(err, registry.ErrLogEntry) {
			t.Fatalf("the same rotation again = %v, want ErrLogEntry (stale chain)", err)
		}
		if _, err := r.PrepareKeyRotation(rotated, oldKid, issued.OperationalKey.JWK); !errors.Is(err, registry.ErrKeyMismatch) {
			t.Fatalf("PrepareKeyRotation naming the old key = %v, want ErrKeyMismatch", err)
		}
		if _, err := r.PrepareKeyRotation(rotated, newKid, newKey); !errors.Is(err, registry.ErrInvalidKey) {
			t.Fatalf("PrepareKeyRotation to the current key = %v, want ErrInvalidKey", err)
		}
		entityJWK, _ := r.EntityJWK()
		raw, _ := json.Marshal(entityJWK)
		if _, err := r.PrepareKeyRotation(rotated, newKid, raw); !errors.Is(err, registry.ErrInvalidKey) {
			t.Fatalf("PrepareKeyRotation to the entity key = %v, want ErrInvalidKey", err)
		}
		// A second rotation from the new key works and chains on.
		_, again := alice.rotate(t, r, rotated)
		_, head2, err := r.VerifyKeyRotation(rotated, again)
		if err != nil || head2.Seq != 3 {
			t.Fatalf("second rotation = %+v, %v", head2, err)
		}
		if _, _, err := r.LifecycleEntry(rotated, &registry.Event{Type: registry.EventRetirement, At: r.Now()}); err != nil {
			t.Fatalf("LifecycleEntry after a rotation: %v", err)
		}
	})
	t.Run("refusals", func(t *testing.T) {
		bob := registerSDKAgent(t, r, "bob", true)
		carol := registerSDKAgent(t, r, "carol", false)
		for name, tc := range map[string]struct {
			agent *registry.Agent
			entry []byte
			want  error
		}{
			"no issuance": {bob.agent, entry, registry.ErrLogPosition},
			"not active":  {carol.agent, entry, registry.ErrTransition},
			"an issuance": {rotated, alice.countersign(t, r, mustPrepareIssuance(t, r, rotated)), registry.ErrLogEntry},
			"garbage":     {rotated, []byte("{"), registry.ErrLogEntry},
			"missing a signature": {rotated, func() []byte {
				_, e := alice.rotate(t, r, rotated)
				return []byte(strings.Replace(string(e), `"new_op":{`, `"new_opx":{`, 1))
			}(), registry.ErrLogEntry},
			"broken prev_op": {rotated, func() []byte {
				_, e := alice.rotate(t, r, rotated)
				return []byte(strings.Replace(string(e), `"prev_op":{"kid":"`+newKid+`","sig":"`, `"prev_op":{"kid":"`+newKid+`","sig":"AAAA`, 1))
			}(), registry.ErrSignatureInvalid},
		} {
			t.Run(name, func(t *testing.T) {
				if _, _, err := r.VerifyKeyRotation(tc.agent, tc.entry); !errors.Is(err, tc.want) {
					t.Fatalf("VerifyKeyRotation = %v, want %v", err, tc.want)
				}
			})
		}
		if _, err := r.PrepareKeyRotation(bob.agent, "x", newKey); !errors.Is(err, registry.ErrLogPosition) {
			t.Fatalf("PrepareKeyRotation with no issuance = %v", err)
		}
		if _, err := r.RotateKey(t.Context(), rotated.FQDN, newKey, registry.LogHead{Seq: 9}, ""); !errors.Is(err, registry.ErrLogPosition) {
			t.Fatalf("RotateKey skipping ahead = %v", err)
		}
		if _, err := r.RotateKey(t.Context(), rotated.FQDN, []byte("nope"), registry.LogHead{Seq: 3}, ""); !errors.Is(err, registry.ErrInvalidKey) {
			t.Fatalf("RotateKey with garbage = %v", err)
		}
	})
}

// mustPrepareIssuance prepares an ISSUANCE for an agent whose stream is
// pretended empty, so a test can submit it where it does not belong.
func mustPrepareIssuance(t *testing.T, r *registry.Registry, a *registry.Agent) []byte {
	t.Helper()
	fresh := *a
	fresh.LogHead = registry.LogHead{}
	prepared, err := r.PrepareIssuance(&fresh)
	if err != nil {
		t.Fatal(err)
	}
	return prepared
}

// signRotation signs a prepared KEY_ROTATION with the current key and the
// new key by hand. dnsid-go's own signer for a rotation rebuilds the
// stream's history first, which needs a log to read. Here the signatures
// go straight into the envelope, and the standard encoder's sorted output
// is the canonical form, since every member is ASCII.
func signRotation(t *testing.T, lr string, prepared []byte, keys *dnsid.LocalKeyProvider, newKid string) []byte {
	t.Helper()
	client, err := c2sptlog.New(lr)
	if err != nil {
		t.Fatal(err)
	}
	pe, err := client.ParsePreparedEvent(prepared)
	if err != nil {
		t.Fatalf("dnsid-go refuses the prepared rotation: %v", err)
	}
	prev, err := keys.Sign(pe.SignedBytes())
	if err != nil {
		t.Fatal(err)
	}
	next, err := keys.SignKey(newKid, pe.SignedBytes())
	if err != nil {
		t.Fatal(err)
	}
	var envelope map[string]any
	if err := json.Unmarshal(prepared, &envelope); err != nil {
		t.Fatal(err)
	}
	envelope["sigs"] = map[string]any{
		"prev_op": map[string]any{"kid": prev.Kid, "sig": base64.RawURLEncoding.EncodeToString(prev.Signature)},
		"new_op":  map[string]any{"kid": next.Kid, "sig": base64.RawURLEncoding.EncodeToString(next.Signature)},
	}
	entry, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	return entry
}
