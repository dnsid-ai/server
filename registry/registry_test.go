package registry

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

var testNow = time.Date(2026, 10, 15, 9, 0, 0, 0, time.UTC)

func newRegistry(t *testing.T) *Registry {
	t.Helper()
	return &Registry{Zone: "agents.example.test", Now: func() time.Time { return testNow }}
}

func TestRegister(t *testing.T) {
	_, key := ed25519JWK(t)
	_, ecKey := p256JWK(t)
	tests := []struct {
		name     string
		reg      Registration
		wantFQDN string // "" means an assigned name under the zone
		wantErr  error
	}{
		{"assigned name", Registration{OperationalKey: key}, "", nil},
		{"caller name", Registration{Name: "alice", OperationalKey: key}, "alice.agents.example.test", nil},
		{"caller name is normalised", Registration{Name: "Alice.", OperationalKey: key}, "alice.agents.example.test", nil},
		{"two labels", Registration{Name: "a.b", OperationalKey: key}, "a.b.agents.example.test", nil},
		{"domain under the zone", Registration{Domain: "bob.agents.example.test", OperationalKey: key}, "bob.agents.example.test", nil},
		{"domain and name that agree", Registration{Name: "bob", Domain: "bob.agents.example.test", OperationalKey: key}, "bob.agents.example.test", nil},
		{"p-256 key", Registration{Name: "carol", OperationalKey: ecKey}, "carol.agents.example.test", nil},
		{"domain outside the zone", Registration{Domain: "bob.other.test", OperationalKey: key}, "", ErrInvalidName},
		{"domain is the zone itself", Registration{Domain: "agents.example.test", OperationalKey: key}, "", ErrInvalidName},
		{"domain and name that disagree", Registration{Name: "alice", Domain: "bob.agents.example.test", OperationalKey: key}, "", ErrInvalidName},
		{"bad label", Registration{Name: "a_b", OperationalKey: key}, "", ErrInvalidName},
		{"no key", Registration{Name: "dave"}, "", ErrInvalidKey},
		{"private key", Registration{Name: "dave", OperationalKey: []byte(`{"kty":"OKP","crv":"Ed25519","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","d":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`)}, "", ErrInvalidKey},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newRegistry(t)
			agent, challenge, err := r.Register(t.Context(), tt.reg)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("Register error = %v, want %v", err, tt.wantErr)
				}
				if list, _ := r.store().ListAgents(t.Context()); len(list) != 0 {
					t.Fatalf("a refused registration stored %d agents", len(list))
				}
				return
			}
			if err != nil {
				t.Fatalf("Register: %v", err)
			}
			if tt.wantFQDN != "" && agent.FQDN != tt.wantFQDN {
				t.Fatalf("FQDN = %q, want %q", agent.FQDN, tt.wantFQDN)
			}
			if !strings.HasSuffix(agent.FQDN, "."+r.Zone) || strings.Count(agent.FQDN, ".") < 3 {
				t.Fatalf("FQDN %q is not a name under the zone", agent.FQDN)
			}
			if agent.State != StateProvisioning {
				t.Fatalf("State = %s, want PROVISIONING", agent.State)
			}
			if !agent.CreatedAt.Equal(testNow) || !agent.LastTransitionAt.Equal(testNow) || !agent.UpdatedAt.Equal(testNow) {
				t.Fatalf("timestamps = %v %v %v, want %v", agent.CreatedAt, agent.LastTransitionAt, agent.UpdatedAt, testNow)
			}
			if string(agent.OperationalKey) != string(tt.reg.OperationalKey) {
				t.Fatalf("OperationalKey = %s, want the registered one", agent.OperationalKey)
			}
			if challenge.FQDN != agent.FQDN || challenge.Nonce == "" || !challenge.IssuedAt.Equal(testNow) || !challenge.ExpiresAt.Equal(testNow.Add(DefaultChallengeTTL)) {
				t.Fatalf("challenge = %+v", challenge)
			}

			stored, err := r.Store.Agent(t.Context(), agent.FQDN)
			if err != nil {
				t.Fatalf("stored agent: %v", err)
			}
			if stored.State != StateProvisioning {
				t.Fatalf("stored State = %s, want PROVISIONING", stored.State)
			}
			storedChallenge, err := r.Store.Challenge(t.Context(), agent.FQDN)
			if err != nil {
				t.Fatalf("stored challenge: %v", err)
			}
			if storedChallenge.Nonce != challenge.Nonce {
				t.Fatalf("stored nonce = %q, want %q", storedChallenge.Nonce, challenge.Nonce)
			}
		})
	}
}

func TestRegisterDuplicate(t *testing.T) {
	_, key := ed25519JWK(t)
	r := newRegistry(t)
	if _, _, err := r.Register(t.Context(), Registration{Name: "alice", OperationalKey: key}); err != nil {
		t.Fatal(err)
	}
	_, _, err := r.Register(t.Context(), Registration{Name: "ALICE", OperationalKey: key})
	if !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("second Register = %v, want ErrAlreadyExists", err)
	}
}

func TestRegisterAssignedNamesDiffer(t *testing.T) {
	_, key := ed25519JWK(t)
	r := newRegistry(t)
	seen := map[string]bool{}
	for range 5 {
		agent, challenge, err := r.Register(t.Context(), Registration{OperationalKey: key})
		if err != nil {
			t.Fatal(err)
		}
		if seen[agent.FQDN] || seen[challenge.Nonce] {
			t.Fatalf("assigned name %q or nonce %q repeated", agent.FQDN, challenge.Nonce)
		}
		seen[agent.FQDN], seen[challenge.Nonce] = true, true
	}
}

func TestRegisterNoZone(t *testing.T) {
	_, key := ed25519JWK(t)
	r := &Registry{}
	_, _, err := r.Register(t.Context(), Registration{Name: "alice", OperationalKey: key})
	if !errors.Is(err, ErrNoZone) {
		t.Fatalf("Register without a zone = %v, want ErrNoZone", err)
	}
}

func TestRegisterChallengeTTL(t *testing.T) {
	_, key := ed25519JWK(t)
	r := newRegistry(t)
	r.ChallengeTTL = time.Minute
	_, challenge, err := r.Register(t.Context(), Registration{Name: "alice", OperationalKey: key})
	if err != nil {
		t.Fatal(err)
	}
	if !challenge.ExpiresAt.Equal(testNow.Add(time.Minute)) {
		t.Fatalf("ExpiresAt = %v, want %v", challenge.ExpiresAt, testNow.Add(time.Minute))
	}
	if challenge.Expired(testNow.Add(59 * time.Second)) {
		t.Fatal("challenge expired before its TTL")
	}
	if !challenge.Expired(testNow.Add(time.Minute)) {
		t.Fatal("challenge not expired at its TTL")
	}
}

func TestRegisterCancelledContext(t *testing.T) {
	_, key := ed25519JWK(t)
	r := newRegistry(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := r.Register(ctx, Registration{Name: "alice", OperationalKey: key}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Register with a cancelled context = %v, want context.Canceled", err)
	}
}

func TestLookup(t *testing.T) {
	_, key := ed25519JWK(t)
	r := newRegistry(t)
	registered, challenge, err := r.Register(t.Context(), Registration{Name: "alice", OperationalKey: key})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("provisioning agent with its challenge", func(t *testing.T) {
		agent, got, err := r.Lookup(t.Context(), "Alice.Agents.Example.Test.")
		if err != nil {
			t.Fatalf("Lookup: %v", err)
		}
		if agent.FQDN != registered.FQDN || agent.State != StateProvisioning {
			t.Fatalf("agent = %+v", agent)
		}
		if got == nil || got.Nonce != challenge.Nonce || !got.ExpiresAt.Equal(challenge.ExpiresAt) {
			t.Fatalf("challenge = %+v, want %+v", got, challenge)
		}
	})

	t.Run("unknown agent", func(t *testing.T) {
		_, _, err := r.Lookup(t.Context(), "nobody.agents.example.test")
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("Lookup(unknown) = %v, want ErrNotFound", err)
		}
	})

	t.Run("not a name", func(t *testing.T) {
		_, _, err := r.Lookup(t.Context(), "not a name")
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("Lookup(not a name) = %v, want ErrNotFound", err)
		}
	})

	t.Run("no challenge outside provisioning", func(t *testing.T) {
		active := *registered
		if err := active.Transition(StateVerifying, testNow); err != nil {
			t.Fatal(err)
		}
		if err := active.Transition(StateActive, testNow); err != nil {
			t.Fatal(err)
		}
		if err := r.Store.UpdateAgent(t.Context(), &active); err != nil {
			t.Fatal(err)
		}
		agent, got, err := r.Lookup(t.Context(), registered.FQDN)
		if err != nil {
			t.Fatalf("Lookup: %v", err)
		}
		if agent.State != StateActive || got != nil {
			t.Fatalf("agent state = %s, challenge = %+v; want ACTIVE and nil", agent.State, got)
		}
	})

	t.Run("provisioning agent without a challenge", func(t *testing.T) {
		if err := r.Store.DeleteChallenge(t.Context(), registered.FQDN); err != nil {
			t.Fatal(err)
		}
		if err := r.Store.UpdateAgent(t.Context(), registered); err != nil {
			t.Fatal(err)
		}
		agent, got, err := r.Lookup(t.Context(), registered.FQDN)
		if err != nil {
			t.Fatalf("Lookup: %v", err)
		}
		if agent.State != StateProvisioning || got != nil {
			t.Fatalf("agent state = %s, challenge = %+v; want PROVISIONING and nil", agent.State, got)
		}
	})
}
