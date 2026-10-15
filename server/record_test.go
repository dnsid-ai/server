package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	dnsid "github.com/dnsid-ai/dnsid-go"

	"github.com/dnsid-ai/server/registry"
)

// entityKeyID reads the kid of the served ek document.
func entityKeyID(t *testing.T, h http.Handler, entityHost string) string {
	t.Helper()
	key := readKeySet(t, http.StatusOK, getHosted(t, h, http.MethodGet, entityHost, registry.EntityKeyPath).Body.Bytes())
	var kid string
	if err := json.Unmarshal(key["kid"], &kid); err != nil {
		t.Fatal(err)
	}
	return kid
}

// TestGetIdentityRecord reads the canonical record: dnsid-go parses it as
// unsigned canonical content, the tags are the record's, signingKid is
// the entity key's, and a kid the registry does not sign with is refused.
func TestGetIdentityRecord(t *testing.T) {
	_, key := testAgentKey(t)
	h, _ := newTestServer(t, Deps{BaseURL: "https://registry.example", Entity: "example.test"})
	created := register(t, h, "alice", key)
	kid := entityKeyID(t, h, "example.test")

	t.Run("canonical content", func(t *testing.T) {
		for _, signingKid := range []string{kid, ""} {
			rec := do(t, h, http.MethodPost, "/api/v1/agent/"+created.Domain+"/record", IdentityRecordRequest{SigningKid: signingKid})
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
			}
			var resp IdentityRecordResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatal(err)
			}
			if resp.FQDN != created.Domain || resp.SigningKid != kid || resp.ExpiresAt != "" {
				t.Fatalf("response = %+v", resp)
			}
			parsed, err := dnsid.ParseUnsignedCanonical(resp.CanonicalContent)
			if err != nil {
				t.Fatalf("dnsid-go does not parse %q: %v", resp.CanonicalContent, err)
			}
			if parsed.GovernanceID != "example.test" || parsed.KeyURI != created.PublicationConfig.KuURL || parsed.EntityKeyURI != created.PublicationConfig.EkURL || parsed.LogRef != created.PublicationConfig.LogRef {
				t.Fatalf("parsed = %+v, publication_config = %+v", parsed, created.PublicationConfig)
			}
			if string(parsed.CanonicalContent()) != resp.CanonicalContent {
				t.Fatalf("canonical content %q is not in canonical form (%q)", resp.CanonicalContent, parsed.CanonicalContent())
			}
			for name, want := range parsed.Tags() {
				if resp.Tags[name] != want {
					t.Errorf("tags[%s] = %q, want %q", name, resp.Tags[name], want)
				}
			}
			if _, ok := resp.Tags["sg"]; ok {
				t.Error("the unsigned record carries sg")
			}
		}
	})

	t.Run("refusals", func(t *testing.T) {
		tests := []struct {
			name     string
			path     string
			body     any
			wantCode int
			wantErr  string
		}{
			{"unknown signing kid", "/api/v1/agent/" + created.Domain + "/record", IdentityRecordRequest{SigningKid: "someone-elses-key"}, http.StatusBadRequest, codeSigningKeyUnknown},
			{"no body", "/api/v1/agent/" + created.Domain + "/record", nil, http.StatusBadRequest, codeInvalidRequest},
			{"unknown agent", "/api/v1/agent/nobody." + testZone + "/record", IdentityRecordRequest{SigningKid: kid}, http.StatusNotFound, codeAgentNotFound},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				rec := do(t, h, http.MethodPost, tt.path, tt.body)
				if rec.Code != tt.wantCode {
					t.Fatalf("status = %d, want %d: %s", rec.Code, tt.wantCode, rec.Body.String())
				}
				if got := decodeError(t, rec); got.Error != tt.wantErr {
					t.Fatalf("error = %q, want %q", got.Error, tt.wantErr)
				}
			})
		}
	})
}

// TestSubmitSignature reads the signed record: with no signature the
// registry signs it, the record is one TXT at _dnsid.<fqdn> that dnsid-go
// parses and validates, and sg verifies under the key the served ek
// document carries, with the agent under one name and the entity under
// another; the entity's own signature is accepted back and any other is
// refused.
func TestSubmitSignature(t *testing.T) {
	_, entityKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, key := testAgentKey(t)
	h, _ := newTestServer(t, Deps{BaseURL: "https://registry.example", Entity: "example.test", EntityKey: entityKey})
	created := register(t, h, "alice", key)
	path := "/api/v1/agent/" + created.Domain + "/signature"

	rec := do(t, h, http.MethodPost, path, SignatureRequest{})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	var resp SignatureResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.FQDN != created.Domain || resp.Status != statusVerification || len(resp.Records) != 1 {
		t.Fatalf("response = %+v", resp)
	}
	r := resp.Records[0]
	if r.Name != "_dnsid."+created.Domain || r.Type != "TXT" || r.TTL <= 0 {
		t.Fatalf("record = %+v", r)
	}
	parsed, err := dnsid.ParseTXTRecord(r.Value)
	if err != nil {
		t.Fatalf("dnsid-go does not parse %q: %v", r.Value, err)
	}
	if err := parsed.Validate(created.Domain); err != nil {
		t.Fatalf("dnsid-go does not validate %q: %v", r.Value, err)
	}

	// The ek document, as a relying party reads it, verifies sg.
	ek := getHosted(t, h, http.MethodGet, "example.test", registry.EntityKeyPath)
	set, err := dnsid.ParseJWKS(ek.Body.Bytes())
	if err != nil {
		t.Fatalf("dnsid-go does not parse the ek document %s: %v", ek.Body.String(), err)
	}
	signing, err := set.CurrentRecordSigningKey(dnsid.DefaultPublishProfile)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(signing.Raw())
	if err != nil {
		t.Fatal(err)
	}
	var pub struct {
		X string `json:"x"`
	}
	if err := json.Unmarshal(raw, &pub); err != nil {
		t.Fatal(err)
	}
	x, err := base64.RawURLEncoding.DecodeString(pub.X)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parsed.Signature)
	if err != nil {
		t.Fatalf("sg is not unpadded base64url: %v", err)
	}
	if !ed25519.Verify(ed25519.PublicKey(x), parsed.CanonicalContent(), sig) || !ed25519.PublicKey(x).Equal(entityKey.Public()) {
		t.Fatal("sg does not verify under the served entity key")
	}

	t.Run("the canonical route agrees", func(t *testing.T) {
		rec := do(t, h, http.MethodPost, "/api/v1/agent/"+created.Domain+"/record", IdentityRecordRequest{})
		var canonical IdentityRecordResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &canonical); err != nil {
			t.Fatal(err)
		}
		if canonical.CanonicalContent != string(parsed.CanonicalContent()) {
			t.Fatalf("canonical %q, signed record's canonical content %q", canonical.CanonicalContent, parsed.CanonicalContent())
		}
	})

	t.Run("the entity's signature is accepted back", func(t *testing.T) {
		rec := do(t, h, http.MethodPost, path, SignatureRequest{Signature: parsed.Signature + "="})
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
		}
		var again SignatureResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &again); err != nil {
			t.Fatal(err)
		}
		if again.Records[0].Value != r.Value {
			t.Fatalf("record %q, want %q", again.Records[0].Value, r.Value)
		}
	})

	t.Run("refusals", func(t *testing.T) {
		forged := base64.RawURLEncoding.EncodeToString(ed25519.Sign(key2(t), parsed.CanonicalContent()))
		tests := []struct {
			name     string
			path     string
			body     any
			wantCode int
			wantErr  string
		}{
			{"another key's signature", path, SignatureRequest{Signature: forged}, http.StatusBadRequest, codeSignatureInvalid},
			{"garbage signature", path, SignatureRequest{Signature: "not base64!"}, http.StatusBadRequest, codeSignatureInvalid},
			{"no body", path, nil, http.StatusBadRequest, codeInvalidRequest},
			{"unknown agent", "/api/v1/agent/nobody." + testZone + "/signature", SignatureRequest{}, http.StatusNotFound, codeAgentNotFound},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				rec := do(t, h, http.MethodPost, tt.path, tt.body)
				if rec.Code != tt.wantCode {
					t.Fatalf("status = %d, want %d: %s", rec.Code, tt.wantCode, rec.Body.String())
				}
				if got := decodeError(t, rec); got.Error != tt.wantErr {
					t.Fatalf("error = %q, want %q", got.Error, tt.wantErr)
				}
			})
		}
	})

	t.Run("http base url gives http urls", func(t *testing.T) {
		h, _ := newTestServer(t, Deps{BaseURL: "http://localhost:8080"})
		created := register(t, h, "bob", key)
		rec := do(t, h, http.MethodPost, "/api/v1/agent/"+created.Domain+"/signature", SignatureRequest{})
		var resp SignatureResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		if v := resp.Records[0].Value; !strings.Contains(v, "ku=http://bob."+testZone+registry.OperationalKeyPath) || !strings.Contains(v, "su=http://localhost:8080/status/bob."+testZone) {
			t.Fatalf("record = %q", v)
		}
	})
}

// key2 is a fresh Ed25519 private key that is nobody's entity key.
func key2(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}
