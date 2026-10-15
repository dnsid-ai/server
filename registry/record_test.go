package registry

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
)

// TestRecordURLs pins where each document of a record lives for the
// hosting configurations an operator can choose: nothing set puts
// everything on the zone; a base URL moves su and the log there and lends
// its scheme to ku and ek; an entity of its own carries ek.
func TestRecordURLs(t *testing.T) {
	agent := &Agent{FQDN: "alice.agents.example.test", LogStream: "stream"}
	tests := []struct {
		name    string
		reg     *Registry
		wantKU  string
		wantEK  string
		wantSU  string
		wantLR  string
		wantErr bool
	}{
		{
			"nothing set is all on the zone",
			&Registry{Zone: "agents.example.test"},
			"https://alice.agents.example.test/.well-known/jwks.json",
			"https://agents.example.test/.well-known/dnsid-ek.json",
			"https://agents.example.test/status/alice.agents.example.test",
			"c2sp-tlog:testnet:https://agents.example.test/log#stream",
			false,
		},
		{
			"base url carries su and the log and lends its scheme",
			&Registry{Zone: "agents.example.test", Hosting: Hosting{BaseURL: "http://localhost:8080"}},
			"http://alice.agents.example.test/.well-known/jwks.json",
			"http://agents.example.test/.well-known/dnsid-ek.json",
			"http://localhost:8080/status/alice.agents.example.test",
			"c2sp-tlog:testnet:http://localhost:8080/log#stream",
			false,
		},
		{
			"entity of its own",
			&Registry{Zone: "agents.example.test", Entity: "example.test", Hosting: Hosting{BaseURL: "https://registry.example"}},
			"https://alice.agents.example.test/.well-known/jwks.json",
			"https://example.test/.well-known/dnsid-ek.json",
			"https://registry.example/status/alice.agents.example.test",
			"c2sp-tlog:testnet:https://registry.example/log#stream",
			false,
		},
		{
			"log prefix and scope of their own, trailing slash dropped",
			&Registry{Zone: "agents.example.test", Hosting: Hosting{BaseURL: "https://registry.example/", LogPrefix: "https://log.example/dnsid/", LogScope: "private-lab"}},
			"https://alice.agents.example.test/.well-known/jwks.json",
			"https://agents.example.test/.well-known/dnsid-ek.json",
			"https://registry.example/status/alice.agents.example.test",
			"c2sp-tlog:private-lab:https://log.example/dnsid#stream",
			false,
		},
		{
			"scheme of its own",
			&Registry{Zone: "agents.example.test", Hosting: Hosting{BaseURL: "http://localhost:8080", Scheme: "https"}},
			"https://alice.agents.example.test/.well-known/jwks.json",
			"https://agents.example.test/.well-known/dnsid-ek.json",
			"http://localhost:8080/status/alice.agents.example.test",
			"c2sp-tlog:testnet:http://localhost:8080/log#stream",
			false,
		},
		{
			"port of its own on the names, none on the base url",
			&Registry{Zone: "agents.example.test", Hosting: Hosting{BaseURL: "https://localhost:8443", Port: "8443"}},
			"https://alice.agents.example.test:8443/.well-known/jwks.json",
			"https://agents.example.test:8443/.well-known/dnsid-ek.json",
			"https://localhost:8443/status/alice.agents.example.test",
			"c2sp-tlog:testnet:https://localhost:8443/log#stream",
			false,
		},
		{
			"public scope needs https",
			&Registry{Zone: "agents.example.test", Hosting: Hosting{BaseURL: "http://localhost:8080", LogScope: "public"}},
			"", "", "", "", true,
		},
		{
			"unknown scope is refused",
			&Registry{Zone: "agents.example.test", Hosting: Hosting{LogScope: "mainnet"}},
			"", "", "", "", true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := tt.reg
			lr, err := r.LogRef(agent)
			if (err != nil) != tt.wantErr {
				t.Fatalf("LogRef error = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil {
				if _, err := r.UnsignedRecord(agent); err == nil {
					t.Fatal("UnsignedRecord built a record with an invalid lr")
				}
				return
			}
			if got := r.OperationalKeyURL(agent.FQDN); got != tt.wantKU {
				t.Errorf("ku = %q, want %q", got, tt.wantKU)
			}
			if got := r.EntityKeyURL(); got != tt.wantEK {
				t.Errorf("ek = %q, want %q", got, tt.wantEK)
			}
			if got := r.StatusURL(agent.FQDN); got != tt.wantSU {
				t.Errorf("su = %q, want %q", got, tt.wantSU)
			}
			if lr != tt.wantLR {
				t.Errorf("lr = %q, want %q", lr, tt.wantLR)
			}
			rec, err := r.UnsignedRecord(agent)
			if err != nil {
				t.Fatal(err)
			}
			if rec.GovernanceID != r.entity() || rec.EntityKeyURI != tt.wantEK || rec.KeyURI != tt.wantKU || rec.StatusURI != tt.wantSU || rec.LogRef != tt.wantLR || rec.Signature != "" {
				t.Fatalf("record = %+v", rec)
			}
		})
	}
}

// TestRecordSignature checks that a record signs under the configured key,
// that the signature verifies and a tampered one does not, and that the
// canonical form and the TXT value agree on every tag.
func TestRecordSignature(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r := &Registry{Zone: "agents.example.test", EntityKey: key}
	agent := &Agent{FQDN: "alice.agents.example.test", LogStream: "stream"}

	rec, err := r.Record(agent)
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	if rec.Signature == "" {
		t.Fatal("Record left sg empty")
	}
	if err := r.VerifyRecordSignature(rec.CanonicalContent(), rec.Signature); err != nil {
		t.Fatalf("the record's own signature does not verify: %v", err)
	}
	if err := r.VerifyRecordSignature(rec.CanonicalContent(), rec.Signature+"="); err != nil {
		t.Fatalf("a padded signature does not verify: %v", err)
	}
	tampered := rec.CanonicalContent()
	tampered[len(tampered)-1] ^= 1
	if err := r.VerifyRecordSignature(tampered, rec.Signature); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("VerifyRecordSignature(tampered) = %v, want ErrSignatureInvalid", err)
	}
	if err := r.VerifyRecordSignature(rec.CanonicalContent(), "not base64!"); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("VerifyRecordSignature(garbage) = %v, want ErrSignatureInvalid", err)
	}

	txt, err := r.RecordTXT(agent)
	if err != nil {
		t.Fatalf("RecordTXT: %v", err)
	}
	if !strings.HasPrefix(txt, "v=dnsid-draft-01;") || !strings.Contains(txt, ";sg=") {
		t.Fatalf("TXT = %q", txt)
	}
	for _, tag := range []string{"gi=agents.example.test", "ek=https://agents.example.test/.well-known/dnsid-ek.json", "ku=https://alice.agents.example.test/.well-known/jwks.json", "su=https://agents.example.test/status/alice.agents.example.test", "lr=c2sp-tlog:testnet:https://agents.example.test/log#stream"} {
		if !strings.Contains(txt, ";"+tag+";") && !strings.HasSuffix(txt, ";"+tag) {
			t.Errorf("TXT lacks %q: %s", tag, txt)
		}
	}

	t.Run("another key does not verify it", func(t *testing.T) {
		other := &Registry{Zone: "agents.example.test"}
		if err := other.VerifyRecordSignature(rec.CanonicalContent(), rec.Signature); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("got %v, want ErrSignatureInvalid", err)
		}
	})
}

// TestEntityKey checks the key the ek document serves: the configured
// key's public half with the thumbprint as kid; a generated one when none
// is configured, stable for the registry's lifetime; and a refusal of a
// key that is not Ed25519.
func TestEntityKey(t *testing.T) {
	t.Run("configured", func(t *testing.T) {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		r := &Registry{EntityKey: key}
		jwk, err := r.EntityJWK()
		if err != nil {
			t.Fatal(err)
		}
		if string(jwk["kty"]) != `"OKP"` || string(jwk["crv"]) != `"Ed25519"` || string(jwk["alg"]) != `"EdDSA"` || string(jwk["use"]) != `"sig"` {
			t.Fatalf("jwk = %s", jwk)
		}
		raw := `{"kty":"OKP","crv":"Ed25519","x":` + string(jwk["x"]) + `}`
		want, err := Thumbprint([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		kid, err := r.EntityKeyID()
		if err != nil {
			t.Fatal(err)
		}
		if kid != want || string(jwk["kid"]) != `"`+want+`"` {
			t.Fatalf("kid = %q / %s, want the thumbprint %q", kid, jwk["kid"], want)
		}
		_, got, err := r.entityKey()
		if err != nil || !got.Equal(pub) {
			t.Fatalf("entityKey public = %x, %v; want the configured key", got, err)
		}
	})

	t.Run("generated once", func(t *testing.T) {
		r := &Registry{}
		first, err := r.EntityKeyID()
		if err != nil {
			t.Fatal(err)
		}
		second, err := r.EntityKeyID()
		if err != nil {
			t.Fatal(err)
		}
		if first == "" || first != second {
			t.Fatalf("kid %q then %q, want one generated key", first, second)
		}
		if r.EntityKey == nil {
			t.Fatal("the generated key is not kept on the Registry")
		}
	})

	t.Run("not ed25519", func(t *testing.T) {
		ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		r := &Registry{Zone: "agents.example.test", EntityKey: ec}
		if _, err := r.EntityJWK(); !errors.Is(err, ErrEntityKey) {
			t.Fatalf("EntityJWK = %v, want ErrEntityKey", err)
		}
		if _, err := r.Record(&Agent{FQDN: "alice.agents.example.test", LogStream: "s"}); !errors.Is(err, ErrEntityKey) {
			t.Fatalf("Record = %v, want ErrEntityKey", err)
		}
	})
}

// TestRegisterAssignsStream checks that every registration gets its own
// log stream, so each agent's lr names a stream of its own.
func TestRegisterAssignsStream(t *testing.T) {
	_, key := ed25519JWK(t)
	r := newRegistry(t)
	seen := map[string]bool{}
	for range 3 {
		agent, _, err := r.Register(t.Context(), Registration{OperationalKey: key})
		if err != nil {
			t.Fatal(err)
		}
		if agent.LogStream == "" || seen[agent.LogStream] {
			t.Fatalf("stream %q is empty or repeated", agent.LogStream)
		}
		seen[agent.LogStream] = true
		stored, _, err := r.Lookup(t.Context(), agent.FQDN)
		if err != nil || stored.LogStream != agent.LogStream {
			t.Fatalf("stored stream = %q, %v; want %q", stored.LogStream, err, agent.LogStream)
		}
	}
}
