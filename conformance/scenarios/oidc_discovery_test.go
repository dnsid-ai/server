package scenarios_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dnsid-ai/server/conformance"
	"github.com/dnsid-ai/server/conformance/scenarios"
)

// modulus is 2048 bits of base64url, the shape of a real RSA modulus.
var modulus = strings.Repeat("A", 342)

// stubIssuer serves a discovery document and a JWKS the way dnsid-server
// does. doc receives the origin the request arrived on, so a conformant
// stub can name itself as issuer. A nil doc serves no discovery document.
func stubIssuer(t *testing.T, doc func(origin string) map[string]any, keys map[string]any) conformance.Target {
	t.Helper()
	mux := http.NewServeMux()
	if doc != nil {
		mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(doc("http://" + r.Host))
		})
	}
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(keys)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return conformance.Target{BaseURL: srv.URL, HTTPClient: srv.Client()}
}

func goodDoc(origin string) map[string]any {
	return map[string]any{
		"issuer":                                origin,
		"token_endpoint":                        origin + "/token",
		"jwks_uri":                              origin + "/jwks",
		"grant_types_supported":                 []string{"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"response_types_supported":              []string{"id_token"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
	}
}

// docWith returns goodDoc with one field replaced. A string value starting
// with "$origin" has the stub's origin substituted.
func docWith(field string, value any) func(string) map[string]any {
	return func(origin string) map[string]any {
		d := goodDoc(origin)
		if s, ok := value.(string); ok && strings.HasPrefix(s, "$origin") {
			value = origin + strings.TrimPrefix(s, "$origin")
		}
		d[field] = value
		return d
	}
}

func goodKey() map[string]any {
	return map[string]any{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "k1", "n": modulus, "e": "AQAB"}
}

// keyWith returns a JWKS of one key: goodKey with one field replaced, or
// removed when value is nil.
func keyWith(field string, value any) map[string]any {
	k := goodKey()
	if value == nil {
		delete(k, field)
	} else {
		k[field] = value
	}
	return map[string]any{"keys": []map[string]any{k}}
}

func runOIDC(t *testing.T, target conformance.Target) (*conformance.Report, conformance.Result) {
	t.Helper()
	r, err := conformance.Run(t.Context(), conformance.Options{
		Target:    target,
		Suites:    []conformance.Suite{conformance.SuiteOIDC},
		Scenarios: only(scenarios.All(), "oidc-discovery"),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, sc := range r.Suites[0].Scenarios {
		if sc.ID == "oidc-discovery" {
			return r, sc
		}
	}
	t.Fatal("oidc-discovery not in report")
	return nil, conformance.Result{}
}

func TestOIDCDiscoveryPasses(t *testing.T) {
	r, got := runOIDC(t, stubIssuer(t, goodDoc, keyWith("", nil)))
	if got.Status != conformance.Pass {
		t.Fatalf("status = %s, want PASS: %+v", got.Status, got.Steps)
	}
	want := []string{"fetch-discovery", "issuer-matches", "endpoints-same-origin", "grant-and-algorithm", "fetch-jwks", "one-rs256-key"}
	if len(got.Steps) != len(want) {
		t.Fatalf("steps = %+v, want %v", got.Steps, want)
	}
	for i, name := range want {
		if got.Steps[i].Name != name {
			t.Fatalf("step %d = %q, want %q", i, got.Steps[i].Name, name)
		}
	}
	if !got.Required() {
		t.Fatal("oidc-discovery is not tagged required")
	}
	if r.Failed() || r.Unreachable() || len(r.RequiredNotPassed()) != 0 {
		t.Fatalf("report flags wrong: failed=%v unreachable=%v required=%v", r.Failed(), r.Unreachable(), r.RequiredNotPassed())
	}
}

// TestOIDCDiscoveryFails runs the scenario against stubs with one defect
// each, so every assertion is shown to catch what it is there for and to
// name the step that caught it.
func TestOIDCDiscoveryFails(t *testing.T) {
	cases := map[string]struct {
		doc    func(origin string) map[string]any
		keys   map[string]any
		step   string
		detail string
	}{
		"issuer with trailing slash":  {docWith("issuer", "$origin/"), keyWith("", nil), "issuer-matches", "ends in a slash"},
		"issuer is another host":      {docWith("issuer", "https://registry.example"), keyWith("", nil), "issuer-matches", "want the base URL"},
		"jwks on another origin":      {docWith("jwks_uri", "https://keys.example/jwks"), keyWith("", nil), "endpoints-same-origin", "jwks_uri"},
		"relative token endpoint":     {docWith("token_endpoint", "/token"), keyWith("", nil), "endpoints-same-origin", "token_endpoint"},
		"token endpoint without path": {docWith("token_endpoint", "$origin"), keyWith("", nil), "endpoints-same-origin", "has no path"},
		"no jwt-bearer grant":         {docWith("grant_types_supported", []string{"client_credentials"}), keyWith("", nil), "grant-and-algorithm", "grant_types_supported"},
		"EdDSA only":                  {docWith("id_token_signing_alg_values_supported", []string{"EdDSA"}), keyWith("", nil), "grant-and-algorithm", "lacks RS256"},
		"no response types":           {docWith("response_types_supported", []string{}), keyWith("", nil), "grant-and-algorithm", "response_types_supported"},
		"jwks missing":                {docWith("jwks_uri", "$origin/nowhere"), keyWith("", nil), "fetch-jwks", "returned 404, want 200"},
		"no keys":                     {goodDoc, map[string]any{"keys": []any{}}, "one-rs256-key", "0 keys"},
		"two keys":                    {goodDoc, map[string]any{"keys": []any{goodKey(), goodKey()}}, "one-rs256-key", "2 keys"},
		"key without kid":             {goodDoc, keyWith("kid", nil), "one-rs256-key", "kid is empty"},
		"key without alg":             {goodDoc, keyWith("alg", nil), "one-rs256-key", `alg = "", want RS256`},
		"Ed25519 key":                 {goodDoc, map[string]any{"keys": []map[string]any{{"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": "k1", "x": strings.Repeat("A", 43)}}}, "one-rs256-key", "want RSA"},
		"encryption key":              {goodDoc, keyWith("use", "enc"), "one-rs256-key", `use = "enc"`},
		"small modulus":               {goodDoc, keyWith("n", strings.Repeat("A", 171)), "one-rs256-key", "1024 bits"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			r, got := runOIDC(t, stubIssuer(t, tc.doc, tc.keys))
			if got.Status != conformance.Fail {
				t.Fatalf("status = %s, want FAIL: %+v", got.Status, got.Steps)
			}
			last := got.Steps[len(got.Steps)-1]
			if last.Name != tc.step || last.Status != conformance.Fail || !strings.Contains(last.Detail, tc.detail) {
				t.Fatalf("failing step = %+v, want %s mentioning %q", last, tc.step, tc.detail)
			}
			if !r.Failed() {
				t.Fatal("report.Failed() = false")
			}
			if missing := r.RequiredNotPassed(); len(missing) != 1 || missing[0].ID != "oidc-discovery" {
				t.Fatalf("RequiredNotPassed = %+v", missing)
			}
		})
	}
}

// TestOIDCDiscoveryAbsentIsPrecondition: a registry with no discovery
// document does not offer OIDC, which is reported rather than failed; with
// --release the required tag still turns it into a failed run.
func TestOIDCDiscoveryAbsentIsPrecondition(t *testing.T) {
	r, got := runOIDC(t, stubIssuer(t, nil, nil))
	if got.Status != conformance.Precondition || got.PreconditionCode != scenarios.CodeOIDCNotSupported {
		t.Fatalf("status = %s code = %q, want PRECONDITION %s: %+v", got.Status, got.PreconditionCode, scenarios.CodeOIDCNotSupported, got.Steps)
	}
	if r.Failed() || r.Unreachable() {
		t.Fatalf("failed=%v unreachable=%v, want neither", r.Failed(), r.Unreachable())
	}
	if missing := r.RequiredNotPassed(); len(missing) != 1 || missing[0].ID != "oidc-discovery" {
		t.Fatalf("RequiredNotPassed = %+v", missing)
	}
}

func TestOIDCDiscoveryNotJSONFails(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("<html>not an issuer</html>"))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	_, got := runOIDC(t, conformance.Target{BaseURL: srv.URL, HTTPClient: srv.Client()})
	if got.Status != conformance.Fail || got.Steps[0].Name != "fetch-discovery" || !strings.Contains(got.Steps[0].Detail, "not a discovery document") {
		t.Fatalf("got %s: %+v", got.Status, got.Steps)
	}
}

func TestOIDCDiscoveryUnreachableIsPrecondition(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	r, got := runOIDC(t, conformance.Target{BaseURL: url})
	if got.Status != conformance.Precondition || got.PreconditionCode != conformance.CodeTargetUnreachable {
		t.Fatalf("status = %s code = %q", got.Status, got.PreconditionCode)
	}
	if !r.Unreachable() {
		t.Fatal("report.Unreachable() = false")
	}
}
