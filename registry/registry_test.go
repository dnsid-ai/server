package registry

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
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
		{"self-managed on its own name", Registration{SelfManaged: true, Domain: "Agent.Example.Org.", OperationalKey: key}, "agent.example.org", nil},
		{"self-managed ignores the name", Registration{SelfManaged: true, Name: "alice", Domain: "agent.example.org", OperationalKey: key}, "agent.example.org", nil},
		{"self-managed without a domain", Registration{SelfManaged: true, Name: "alice", OperationalKey: key}, "", ErrInvalidName},
		{"self-managed in the zone", Registration{SelfManaged: true, Domain: "alice.agents.example.test", OperationalKey: key}, "", ErrInvalidName},
		{"self-managed on the zone itself", Registration{SelfManaged: true, Domain: "agents.example.test", OperationalKey: key}, "", ErrInvalidName},
		{"self-managed bad name", Registration{SelfManaged: true, Domain: "a_b.example.org", OperationalKey: key}, "", ErrInvalidName},
		{"self-managed without a key", Registration{SelfManaged: true, Domain: "agent.example.org"}, "", ErrInvalidKey},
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
				if list, _ := r.store().ListAgents(t.Context(), "", 0); len(list) != 0 {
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
			if !tt.reg.SelfManaged && (!strings.HasSuffix(agent.FQDN, "."+r.Zone) || strings.Count(agent.FQDN, ".") < 3) {
				t.Fatalf("FQDN %q is not a name under the zone", agent.FQDN)
			}
			if agent.SelfManaged != tt.reg.SelfManaged {
				t.Fatalf("SelfManaged = %v, want %v", agent.SelfManaged, tt.reg.SelfManaged)
			}
			if agent.State != StateProvisioning {
				t.Fatalf("State = %s, want PROVISIONING", agent.State)
			}
			if !agent.CreatedAt.Equal(testNow) || !agent.LastTransitionAt.Equal(testNow) || !agent.UpdatedAt.Equal(testNow) {
				t.Fatalf("timestamps = %v %v %v, want %v", agent.CreatedAt, agent.LastTransitionAt, agent.UpdatedAt, testNow)
			}
			if string(agent.OperationalKey.JWK) != string(tt.reg.OperationalKey) || !agent.OperationalKey.Since.Equal(testNow) || len(agent.KeyHistory) != 0 {
				t.Fatalf("OperationalKey = %+v with history %v, want the registered one since %v", agent.OperationalKey, agent.KeyHistory, testNow)
			}
			if challenge.FQDN != agent.FQDN || challenge.Nonce == "" || !challenge.IssuedAt.Equal(testNow) || !challenge.ExpiresAt.Equal(testNow.Add(DefaultChallengeTTL)) {
				t.Fatalf("challenge = %+v", challenge)
			}

			stored, err := r.Store.Agent(t.Context(), agent.FQDN)
			if err != nil {
				t.Fatalf("stored agent: %v", err)
			}
			if stored.State != StateProvisioning || stored.SelfManaged != tt.reg.SelfManaged {
				t.Fatalf("stored agent = %+v, want PROVISIONING with SelfManaged %v", stored, tt.reg.SelfManaged)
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

// signNonce signs the nonce the way dnsid-go does for an Ed25519 key.
func signNonce(priv ed25519.PrivateKey, nonce string) []byte {
	return ed25519.Sign(priv, []byte(nonce))
}

func TestAnswerChallenge(t *testing.T) {
	priv, key := ed25519JWK(t)
	otherPriv, _ := ed25519JWK(t)

	// setup registers alice and returns the registry and her challenge.
	setup := func(t *testing.T) (*Registry, *Challenge) {
		t.Helper()
		r := newRegistry(t)
		_, challenge, err := r.Register(t.Context(), Registration{Name: "alice", OperationalKey: key})
		if err != nil {
			t.Fatal(err)
		}
		return r, challenge
	}

	tests := []struct {
		name    string
		fqdn    string
		nonce   func(c *Challenge) string
		sig     func(c *Challenge) []byte
		before  func(t *testing.T, r *Registry, c *Challenge)
		wantErr error
	}{
		{"right answer", "alice.agents.example.test", func(c *Challenge) string { return c.Nonce }, func(c *Challenge) []byte { return signNonce(priv, c.Nonce) }, nil, nil},
		{"name is normalised", "ALICE.agents.example.test.", func(c *Challenge) string { return c.Nonce }, func(c *Challenge) []byte { return signNonce(priv, c.Nonce) }, nil, nil},
		{"unknown agent", "nobody.agents.example.test", func(c *Challenge) string { return c.Nonce }, func(c *Challenge) []byte { return signNonce(priv, c.Nonce) }, nil, ErrNotFound},
		{"not a name", "not a name", func(c *Challenge) string { return c.Nonce }, func(c *Challenge) []byte { return signNonce(priv, c.Nonce) }, nil, ErrNotFound},
		{"nonce withheld", "alice.agents.example.test", func(*Challenge) string { return "" }, func(c *Challenge) []byte { return signNonce(priv, c.Nonce) }, nil, ErrChallengeMismatch},
		{"wrong nonce", "alice.agents.example.test", func(*Challenge) string { return "someone-elses-nonce" }, func(c *Challenge) []byte { return signNonce(priv, c.Nonce) }, nil, ErrChallengeMismatch},
		{"wrong key", "alice.agents.example.test", func(c *Challenge) string { return c.Nonce }, func(c *Challenge) []byte { return signNonce(otherPriv, c.Nonce) }, nil, ErrSignatureInvalid},
		{"signature over something else", "alice.agents.example.test", func(c *Challenge) string { return c.Nonce }, func(*Challenge) []byte { return signNonce(priv, "something else") }, nil, ErrSignatureInvalid},
		{"empty signature", "alice.agents.example.test", func(c *Challenge) string { return c.Nonce }, func(*Challenge) []byte { return nil }, nil, ErrSignatureInvalid},
		{"expired", "alice.agents.example.test", func(c *Challenge) string { return c.Nonce }, func(c *Challenge) []byte { return signNonce(priv, c.Nonce) },
			func(_ *testing.T, r *Registry, _ *Challenge) {
				r.Now = func() time.Time { return testNow.Add(DefaultChallengeTTL) }
			}, ErrChallengeExpired},
		{"no challenge stored", "alice.agents.example.test", func(c *Challenge) string { return c.Nonce }, func(c *Challenge) []byte { return signNonce(priv, c.Nonce) },
			func(t *testing.T, r *Registry, c *Challenge) {
				if err := r.Store.DeleteChallenge(t.Context(), c.FQDN); err != nil {
					t.Fatal(err)
				}
			}, ErrChallengeMismatch},
		{"already active", "alice.agents.example.test", func(c *Challenge) string { return c.Nonce }, func(c *Challenge) []byte { return signNonce(priv, c.Nonce) },
			func(t *testing.T, r *Registry, c *Challenge) {
				if _, err := r.AnswerChallenge(t.Context(), c.FQDN, c.Nonce, signNonce(priv, c.Nonce)); err != nil {
					t.Fatal(err)
				}
			}, ErrTransition},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, challenge := setup(t)
			if tt.before != nil {
				tt.before(t, r, challenge)
			}
			agent, err := r.AnswerChallenge(t.Context(), tt.fqdn, tt.nonce(challenge), tt.sig(challenge))
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("AnswerChallenge = %v, want %v", err, tt.wantErr)
				}
				if errors.Is(err, ErrTransition) {
					var te *TransitionError
					if !errors.As(err, &te) || te.From != StateActive || te.To != StateVerifying {
						t.Fatalf("transition error = %v, want ACTIVE to VERIFYING", err)
					}
					return
				}
				// A refused answer leaves the agent as it was.
				stored, _, lookupErr := r.Lookup(t.Context(), "alice.agents.example.test")
				if lookupErr != nil {
					t.Fatal(lookupErr)
				}
				if stored.State != StateProvisioning {
					t.Fatalf("state after a refused answer = %s, want PROVISIONING", stored.State)
				}
				return
			}
			if err != nil {
				t.Fatalf("AnswerChallenge: %v", err)
			}
			if agent.State != StateActive || !agent.LastTransitionAt.Equal(testNow) {
				t.Fatalf("agent = %+v, want ACTIVE at %v", agent, testNow)
			}
			stored, gotChallenge, err := r.Lookup(t.Context(), "alice.agents.example.test")
			if err != nil {
				t.Fatal(err)
			}
			if stored.State != StateActive || gotChallenge != nil {
				t.Fatalf("stored = %s with challenge %+v, want ACTIVE and none", stored.State, gotChallenge)
			}
			if _, err := r.Store.Challenge(t.Context(), stored.FQDN); !errors.Is(err, ErrNotFound) {
				t.Fatalf("challenge after the answer = %v, want ErrNotFound (consumed)", err)
			}
		})
	}
}

func TestAnswerChallengeP256(t *testing.T) {
	priv, key := p256JWK(t)
	r := newRegistry(t)
	_, challenge, err := r.Register(t.Context(), Registration{Name: "carol", OperationalKey: key})
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(challenge.Nonce))
	rr, ss, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	rr.FillBytes(sig[:32])
	ss.FillBytes(sig[32:])
	agent, err := r.AnswerChallenge(t.Context(), challenge.FQDN, challenge.Nonce, sig)
	if err != nil {
		t.Fatalf("AnswerChallenge: %v", err)
	}
	if agent.State != StateActive {
		t.Fatalf("state = %s, want ACTIVE", agent.State)
	}
}

func TestReject(t *testing.T) {
	_, key := ed25519JWK(t)
	tests := []struct {
		name    string
		prepare func(t *testing.T, r *Registry) string // returns the name to reject
		wantErr error
	}{
		{"provisioning agent", func(t *testing.T, r *Registry) string {
			agent, _, err := r.Register(t.Context(), Registration{Name: "alice", OperationalKey: key})
			if err != nil {
				t.Fatal(err)
			}
			return agent.FQDN
		}, nil},
		{"name is normalised", func(t *testing.T, r *Registry) string {
			if _, _, err := r.Register(t.Context(), Registration{Name: "alice", OperationalKey: key}); err != nil {
				t.Fatal(err)
			}
			return "Alice.Agents.Example.Test."
		}, nil},
		{"unknown agent", func(*testing.T, *Registry) string { return "nobody.agents.example.test" }, ErrNotFound},
		{"not a name", func(*testing.T, *Registry) string { return "not a name" }, ErrNotFound},
		{"active agent", func(t *testing.T, r *Registry) string {
			priv, key := ed25519JWK(t)
			agent, challenge, err := r.Register(t.Context(), Registration{Name: "bob", OperationalKey: key})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := r.AnswerChallenge(t.Context(), agent.FQDN, challenge.Nonce, ed25519.Sign(priv, []byte(challenge.Nonce))); err != nil {
				t.Fatal(err)
			}
			return agent.FQDN
		}, ErrTransition},
		{"rejected agent", func(t *testing.T, r *Registry) string {
			agent, _, err := r.Register(t.Context(), Registration{Name: "carol", OperationalKey: key})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := r.Reject(t.Context(), agent.FQDN, "admin"); err != nil {
				t.Fatal(err)
			}
			return agent.FQDN
		}, ErrTransition},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newRegistry(t)
			fqdn := tt.prepare(t, r)
			before, _ := r.store().Agent(t.Context(), fqdn)
			later := testNow.Add(time.Minute)
			r.Now = func() time.Time { return later }
			agent, err := r.Reject(t.Context(), fqdn, "admin")
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("Reject error = %v, want %v", err, tt.wantErr)
				}
				if before != nil {
					after, _ := r.store().Agent(t.Context(), fqdn)
					if after.State != before.State || after.RevocationReason != before.RevocationReason {
						t.Fatalf("a refused reject changed the agent: %+v", after)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("Reject: %v", err)
			}
			if agent.State != StateRevoked || agent.RevocationReason != ReasonPolicyViolation || !agent.LastTransitionAt.Equal(later) {
				t.Fatalf("rejected agent = %+v", agent)
			}
			stored, err := r.store().Agent(t.Context(), agent.FQDN)
			if err != nil {
				t.Fatal(err)
			}
			if stored.State != StateRevoked || stored.RevocationReason != ReasonPolicyViolation {
				t.Fatalf("stored agent = %+v, want REVOKED policyViolation", stored)
			}
			if _, err := r.store().Challenge(t.Context(), agent.FQDN); !errors.Is(err, ErrNotFound) {
				t.Fatalf("challenge after reject = %v, want it withdrawn", err)
			}
		})
	}
}
