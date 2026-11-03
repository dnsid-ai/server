package conformance_test

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"filippo.io/edwards25519"
	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/conformance"
)

// createRequest is the registration body as the stub sees it.
type createRequest struct {
	Managed   *bool          `json:"managed"`
	Domain    string         `json:"domain"`
	PublicKey map[string]any `json:"public_key"`
}

// answer is one canned HTTP answer of the stub.
type answer struct {
	status int
	body   string
}

// The name the stub registers every agent under, its zone, the path of
// its operational key document, and the passing answers.
const (
	stubZone      = "agents.test"
	stubEntity    = "example.test"
	stubFQDN      = "a1b2." + stubZone
	jwksPath      = "/.well-known/jwks.json"
	jwksURL       = "https://" + stubFQDN + jwksPath
	entityKeyPath = "/.well-known/dnsid/entity.jwks"
	entityKeyURL  = "https://" + stubEntity + entityKeyPath
	statusDir     = "/.well-known/dnsid/status/"
	document      = `{"state":"PROVISIONING","lastTransitionAt":"2026-10-14T12:00:00Z"}`
	created       = `{"id":"` + stubFQDN + `","domain":"` + stubFQDN + `","domain_display":"` + stubFQDN + `","status":"VERIFICATION","status_url":"http://registry.test/api/v1/agent/` + stubFQDN + `/status","publication_config":{}}`
	notFound      = `{"error":"not_found","message":"no agent at this name"}`
	noDocument    = `{"error":"not_found","message":"no such document on this host"}`
	statusURL     = "https://registry.test/.well-known/dnsid/status/" + stubFQDN
	stubStream    = "c3R1Yi1zdHJlYW0tMQ"
	logRef        = "c2sp-tlog:public:" + stubTLogPrefix + "#" + stubStream
	provisioning  = `{"id":"` + stubFQDN + `","domain":"` + stubFQDN + `","status":"VERIFICATION","protocolStatus":{"state":"PROVISIONING","lastTransitionAt":"2026-10-14T12:00:00Z"},"dns_published":true,` +
		`"publication_config":{"publish_profile":"dnsid-draft-01","ku_url":"` + jwksURL + `","ek_url":"` + entityKeyURL + `","governance_id":"` + stubEntity + `","status_url":"` + statusURL + `","log_ref":"` + logRef + `"},` +
		`"created_at":"2026-10-14T12:00:00Z","updated_at":"2026-10-14T12:00:00Z"}`
	ready = `{"id":"` + stubFQDN + `","domain":"` + stubFQDN + `","status":"READY","protocolStatus":{"state":"ACTIVE","lastTransitionAt":"2026-10-14T12:01:00Z"},"dns_published":true,"chain_record_status":"accepted",` +
		`"publication_config":{"publish_profile":"dnsid-draft-01","ku_url":"` + jwksURL + `","ek_url":"` + entityKeyURL + `","governance_id":"` + stubEntity + `","status_url":"` + statusURL + `","log_ref":"` + logRef + `"},` +
		`"created_at":"2026-10-14T12:00:00Z","updated_at":"2026-10-14T12:01:00Z"}`
	activeDocument = `{"state":"ACTIVE","lastTransitionAt":"2026-10-14T12:01:00Z"}`
	badRequest     = `{"error":"bad_request","message":"the body is not the request shape"}`
	invalidCursor  = `{"error":"invalid_cursor","message":"not a cursor this registry issued"}`
	listEntry      = `{"id":"` + stubFQDN + `","domain":"` + stubFQDN + `","domain_display":"` + stubFQDN + `","environment":"","status":"VERIFICATION","created_at":"2026-10-14T12:00:00Z","updated_at":"2026-10-14T12:00:00Z"}`
	otherEntry     = `{"id":"other.agents.test","domain":"other.agents.test","domain_display":"other.agents.test","environment":"","status":"VERIFICATION","created_at":"2026-10-14T12:00:00Z","updated_at":"2026-10-14T12:00:00Z"}`
)

// stubRegistrar answers the routes agent-register, agent-jwks,
// status-service and agent-list use
// with canned answers, routing a host the way a registry does (the
// registered agent's name reaches its documents, every other host the
// API), and records what it was sent. Zero fields take the passing answers: a
// registration gets the status registrationStatus gives it or create,
// and the operational key document is the registered key completed with
// a kid and an alg, unless one of the fields says otherwise. The list is
// what was registered, in name order, paged as the server pages it,
// unless list says otherwise; with distinctNames the n-th registration
// is named a1b2-n, so the list has distinct agents to page.
type stubRegistrar struct {
	create          answer
	distinctNames   bool     // name the n-th registration a1b2-n rather than all of them stubFQDN
	registered      []string // every name a registration answered with, in order
	list            answer   // every page of the list that passes the limit and cursor checks, when set
	lists           []string // the request URI of every list request
	refuse          answer   // every refused registration, when set
	lenient         bool     // accept every registration
	apexZone        string   // --apex-zone for the run; the stub registers it like any name
	status          answer   // the registered agent's status
	unknown         answer   // any other agent's status
	anyHost         bool     // serve the documents on every host, as a registry that ignores Host would
	exactHost       bool     // serve them on the name as registered only, sending every other spelling to the API
	jwks            answer   // the operational key document, built from the registered key when zero
	jwksEdit        func(key map[string]any)
	jwksContentType string
	entityJWKS      answer        // the entity key document, the ed25519-a fixture when zero
	entityHosts     []string      // the hosts the entity key document is served on; nil means every API host
	entityIsAgent   bool          // serve the registered operational key as the entity key
	record          answer        // the record route's answer, built from the stub's record when zero
	signature       answer        // the signature route's answer, the stub's record signed by its entity key when zero
	document        answer        // the registered agent's status document
	documentType    string        // its Content-Type
	documentFor     string        // the name the last status document request named
	signatureAgain  answer        // the signature route's answer from the second call on, the first's when zero
	tlog            *stubTLog     // the log under the API's host; an empty one when nil
	signatures      int           // how many times the signature route was called
	active          answer        // the agent's status once activated, ready when zero
	activeDocument  answer        // its status document once activated
	prepare         answer        // the prepare route's answer, built from the registered key when zero
	events          answer        // the events route's answer, built from the submission when zero
	otherLogRef     bool          // prepare an entry for a stream other than the published one
	prepareFor      string        // prepare an entry for this name instead of the agent's
	replayStatus    int           // the status of a prepare replay, 200 when zero
	acceptTampered  bool          // accept a submission whose bytes differ from the preparation
	acceptAnything  bool          // accept a submission with no preparation to check it against
	invalidEntry    string        // the 422 body for a submission that is no entry, invalidEntry when empty
	replayDiffers   bool          // answer each replay with another result
	replays         uint64        // how many replays the events route answered
	replayAppends   bool          // append the entry again on a replay
	issuance        *stubIssuance // the agent's preparation, nil until the prepare route made one
	activated       bool          // whether the events route accepted the entry
	got             createRequest
	bodies          [][]byte // every registration body, as received
	gotHost         string   // the last host a request for the agent's documents came in on
	hosts           []string // the Host header of every request, as sent
}

// registrationStatus judges a registration body the way the registry
// does and returns 0 to create the agent, 400 for a body it cannot use
// and 403 for a self-managed agent. The key must be a public Ed25519 JWK
// for signing whose point is canonical and not of small order, a domain
// a name under the zone, and a capabilities URL https with no fragment.
func registrationStatus(raw []byte) int {
	var req struct {
		Managed         *bool           `json:"managed"`
		Domain          string          `json:"domain"`
		CapabilitiesURL string          `json:"capabilities_url"`
		PublicKey       json.RawMessage `json:"public_key"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return http.StatusBadRequest
	}
	if req.Managed != nil && !*req.Managed {
		return http.StatusForbidden
	}
	if req.Domain != "" {
		if name, err := dnsid.NormalizeFQDN(req.Domain); err != nil || !strings.HasSuffix(name, "."+stubZone) {
			return http.StatusBadRequest
		}
	}
	if req.CapabilitiesURL != "" {
		if u, err := url.Parse(req.CapabilitiesURL); err != nil || u.Scheme != "https" || u.Fragment != "" {
			return http.StatusBadRequest
		}
	}
	key, err := jwk.ParseKey(req.PublicKey)
	if err != nil {
		return http.StatusBadRequest
	}
	if _, private := key.(jwk.OKPPrivateKey); private {
		return http.StatusBadRequest
	}
	okp, ok := key.(jwk.OKPPublicKey)
	if !ok {
		return http.StatusBadRequest
	}
	if crv, ok := okp.Crv(); !ok || crv != jwa.Ed25519() {
		return http.StatusBadRequest
	}
	if use, ok := key.KeyUsage(); ok && use != string(jwk.ForSignature) {
		return http.StatusBadRequest
	}
	var pub ed25519.PublicKey
	if err := jwk.Export(key, &pub); err != nil {
		return http.StatusBadRequest
	}
	point, err := new(edwards25519.Point).SetBytes(pub)
	if err != nil || !bytes.Equal(point.Bytes(), pub) ||
		new(edwards25519.Point).MultByCofactor(point).Equal(edwards25519.NewIdentityPoint()) == 1 {
		return http.StatusBadRequest
	}
	return 0
}

// agentHost returns host as a registry looks it up: in lower case
// without its port or trailing dot.
func agentHost(host string) string {
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

// servedJWKS is the operational key document the stub serves for the
// registered key: the JWK as sent, with its RFC 7638 thumbprint as kid
// and EdDSA as alg when it carried none, as the registry completes it.
func (s *stubRegistrar) servedJWKS() (string, error) {
	key := make(map[string]any, len(s.got.PublicKey)+2)
	for k, v := range s.got.PublicKey {
		key[k] = v
	}
	if kid, _ := key["kid"].(string); kid == "" {
		x, _ := key["x"].(string)
		sum := sha256.Sum256([]byte(`{"crv":"Ed25519","kty":"OKP","x":"` + x + `"}`))
		key["kid"] = base64.RawURLEncoding.EncodeToString(sum[:])
	}
	if _, ok := key["alg"]; !ok {
		key["alg"] = "EdDSA"
	}
	if s.jwksEdit != nil {
		s.jwksEdit(key)
	}
	doc, err := json.Marshal(map[string]any{"keys": []any{key}})
	return string(doc), err
}

func (s *stubRegistrar) target(t *testing.T) conformance.Target {
	t.Helper()
	if s.create.status == 0 {
		s.create = answer{http.StatusCreated, created}
	}
	if s.status.status == 0 {
		s.status = answer{http.StatusOK, provisioning}
	}
	if s.unknown.status == 0 {
		s.unknown = answer{http.StatusNotFound, notFound}
	}
	if s.jwksContentType == "" {
		s.jwksContentType = "application/json"
	}
	if s.document.status == 0 {
		s.document = answer{http.StatusOK, document}
	}
	if s.active.status == 0 {
		s.active = answer{http.StatusOK, ready}
	}
	if s.activeDocument.status == 0 {
		s.activeDocument = answer{http.StatusOK, activeDocument}
	}
	if s.documentType == "" {
		s.documentType = "application/json"
	}
	write := func(w http.ResponseWriter, a answer) {
		if w.Header().Get("Content-Type") == "" {
			w.Header().Set("Content-Type", "application/json")
		}
		w.WriteHeader(a.status)
		_, _ = w.Write([]byte(a.body))
	}
	// The API's routes and the documents on an agent's host are two muxes,
	// so that the documents are absent on the API's host and the API on an
	// agent's, as a registry serves them. A host that is no agent's
	// reaches the API, whatever it is.
	api, docs := http.NewServeMux(), http.NewServeMux()
	byHost := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.hosts = append(s.hosts, r.Host)
		spelled := r.Host
		if !s.exactHost {
			spelled = agentHost(r.Host)
		}
		switch {
		case s.anyHost && r.URL.Path == jwksPath, spelled == stubFQDN:
			s.gotHost = r.Host
			docs.ServeHTTP(w, r)
		default:
			api.ServeHTTP(w, r)
		}
	})
	// The handlers assert and return rather than require: they run on the
	// server's goroutine, where FailNow is undefined.
	api.HandleFunc("POST /api/v1/agent", func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if !assert.NoError(t, err) || !assert.Equal(t, "application/json", r.Header.Get("Content-Type")) {
			write(w, answer{http.StatusBadRequest, badRequest})
			return
		}
		s.bodies = append(s.bodies, raw)
		if status := registrationStatus(raw); status != 0 && !s.lenient {
			if s.refuse.status != 0 {
				write(w, s.refuse)
				return
			}
			write(w, answer{status, badRequest})
			return
		}
		if json.Unmarshal(raw, &s.got) != nil {
			s.got = createRequest{}
		}
		// A registration is a new agent, so whatever the last one
		// prepared or submitted is gone, its stream with it.
		s.issuance, s.activated, s.tlog.entries = nil, false, nil
		name := stubFQDN
		if n := len(s.registered) + 1; s.distinctNames && n > 1 {
			name = "a1b2-" + strconv.Itoa(n) + "." + stubZone
		}
		s.registered = append(s.registered, name)
		write(w, answer{s.create.status, strings.ReplaceAll(s.create.body, stubFQDN, name)})
	})
	// The list pages the registered names in order, limit at a time, the
	// cursor being the last name of the previous page encoded; a limit
	// outside 1 to 200 or a cursor naming no registered agent is refused.
	api.HandleFunc("GET /api/v1/agent", func(w http.ResponseWriter, r *http.Request) {
		s.lists = append(s.lists, r.URL.RequestURI())
		query := r.URL.Query()
		limit := 50
		if v := query.Get("limit"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > 200 {
				write(w, answer{http.StatusBadRequest, badRequest})
				return
			}
			limit = n
		}
		after := ""
		if c, present := query["cursor"]; present {
			raw, err := base64.RawURLEncoding.DecodeString(c[0])
			if err != nil || !slices.Contains(s.registered, string(raw)) {
				write(w, answer{http.StatusBadRequest, invalidCursor})
				return
			}
			after = string(raw)
		}
		if s.list.status != 0 {
			write(w, s.list)
			return
		}
		names := slices.Compact(slices.Sorted(slices.Values(s.registered)))
		entries := []json.RawMessage{}
		page := map[string]any{"agents": &entries}
		for _, name := range names {
			if name <= after {
				continue
			}
			if len(entries) == limit {
				page["next_cursor"] = base64.RawURLEncoding.EncodeToString([]byte(names[slices.Index(names, name)-1]))
				break
			}
			entries = append(entries, json.RawMessage(strings.ReplaceAll(listEntry, stubFQDN, name)))
		}
		body, err := json.Marshal(page)
		if !assert.NoError(t, err) {
			write(w, answer{http.StatusInternalServerError, `{"error":"internal","message":"stub"}`})
			return
		}
		write(w, answer{http.StatusOK, string(body)})
	})
	api.HandleFunc("GET /api/v1/agent/{fqdn}/status", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("fqdn") != stubFQDN {
			write(w, s.unknown)
			return
		}
		if s.activated {
			write(w, s.active)
			return
		}
		write(w, s.status)
	})
	s.registerIssuance(t, api, write)
	// The entity key is one for the registry, served on every host that
	// reaches the API unless the stub is told which hosts carry it. Its
	// private half signs the stub's record.
	entityKey := fixture(t, "ed25519-a")
	if s.record.status == 0 {
		s.record = answer{http.StatusOK, stubRecord(t).canonicalAnswer()}
	}
	if s.signature.status == 0 {
		s.signature = answer{http.StatusAccepted, stubRecord(t).signedAnswer(t)}
	}
	api.HandleFunc("POST /api/v1/agent/{fqdn}/record", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("fqdn") != stubFQDN {
			write(w, s.unknown)
			return
		}
		write(w, s.record)
	})
	api.HandleFunc("POST /api/v1/agent/{fqdn}/signature", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("fqdn") != stubFQDN {
			write(w, s.unknown)
			return
		}
		s.signatures++
		if s.signatures > 1 && s.signatureAgain.status != 0 {
			write(w, s.signatureAgain)
			return
		}
		write(w, s.signature)
	})
	api.HandleFunc("GET "+entityKeyPath, func(w http.ResponseWriter, r *http.Request) {
		if s.entityHosts != nil && !slices.Contains(s.entityHosts, agentHost(r.Host)) {
			http.NotFound(w, r)
			return
		}
		switch {
		case s.entityJWKS.status != 0:
			write(w, s.entityJWKS)
		case s.entityIsAgent:
			doc, err := s.servedJWKS()
			if !assert.NoError(t, err) {
				write(w, answer{http.StatusInternalServerError, `{"error":"internal","message":"stub"}`})
				return
			}
			write(w, answer{http.StatusOK, doc})
		default:
			write(w, answer{http.StatusOK, `{"keys":[` + entityKey + `]}`})
		}
	})
	if s.tlog == nil {
		s.tlog = &stubTLog{}
	}
	s.tlog.register(t, api, write)
	api.HandleFunc("GET "+statusDir+"{fqdn}", func(w http.ResponseWriter, r *http.Request) {
		s.documentFor = r.PathValue("fqdn")
		if s.documentFor != stubFQDN {
			write(w, s.unknown)
			return
		}
		w.Header().Set("Content-Type", s.documentType)
		if s.activated {
			write(w, s.activeDocument)
			return
		}
		write(w, s.document)
	})
	docs.HandleFunc("GET "+jwksPath, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", s.jwksContentType)
		if s.jwks.status != 0 {
			write(w, s.jwks)
			return
		}
		doc, err := s.servedJWKS()
		if !assert.NoError(t, err) {
			write(w, answer{http.StatusInternalServerError, `{"error":"internal","message":"stub"}`})
			return
		}
		write(w, answer{http.StatusOK, doc})
	})
	srv := httptest.NewServer(byHost)
	t.Cleanup(srv.Close)
	return conformance.Target{BaseURL: srv.URL, HTTPClient: srv.Client(), ApexZone: s.apexZone}
}

const registerTags = "@register,@status-provisioning,@status-unknown"

// TestAgentRegisterPasses checks the passing shape and that the runner
// played the agent: it asked for a managed agent, let the registry pick
// the name, sent an Ed25519 public JWK, and read the status back under
// the name it was given.
func TestAgentRegisterPasses(t *testing.T) {
	stub := &stubRegistrar{}
	status, out := runCore(t, stub.target(t), registerTags)
	require.Equalf(t, 0, status, "report:\n%s", out)
	assert.Contains(t, out, "3 scenarios (3 passed)")
	assert.Contains(t, out, "the runner holds a fresh operational key", "the Background should run")

	req := stub.got
	require.NotNil(t, req.Managed, "the request does not say managed")
	assert.True(t, *req.Managed)
	assert.Empty(t, req.Domain, "the runner should let the registry assign the name")
	assert.Equal(t, "OKP", req.PublicKey["kty"])
	assert.Equal(t, "Ed25519", req.PublicKey["crv"])
	assert.NotEmpty(t, req.PublicKey["x"])
	assert.NotContains(t, req.PublicKey, "d", "the request carries the private key")
}

// TestAgentRegisterFails gives the registry one wrong answer at a time
// and checks the run fails with a detail naming the fault, while the
// scenarios that do not read that answer still pass.
func TestAgentRegisterFails(t *testing.T) {
	base := provisioning
	cases := map[string]struct {
		stub   stubRegistrar
		detail string
		passed int
	}{
		"not created":      {stubRegistrar{create: answer{http.StatusOK, created}}, "HTTP 200", 1},
		"refused":          {stubRegistrar{create: answer{http.StatusBadRequest, `{"error":"invalid_public_key","message":"no"}`}}, "invalid_public_key", 1},
		"refused, no body": {stubRegistrar{create: answer{http.StatusInternalServerError, ``}}, "no error code", 1},
		"not json":         {stubRegistrar{create: answer{http.StatusCreated, `created`}}, "not the expected JSON", 1},
		"no id":            {stubRegistrar{create: answer{http.StatusCreated, `{"domain":"a.agents.test","status":"VERIFICATION","status_url":"u"}`}}, "no id", 1},
		"no domain":        {stubRegistrar{create: answer{http.StatusCreated, `{"id":"x","status":"VERIFICATION","status_url":"u"}`}}, "no domain", 1},
		"wrong status":     {stubRegistrar{create: answer{http.StatusCreated, `{"id":"x","domain":"a.agents.test","status":"READY","status_url":"u"}`}}, `status "READY"`, 1},
		"no status_url":    {stubRegistrar{create: answer{http.StatusCreated, `{"id":"x","domain":"a.agents.test","status":"VERIFICATION"}`}}, "no status_url", 1},
		"domain not normalized": {stubRegistrar{create: answer{http.StatusCreated,
			`{"id":"x","domain":"A.agents.test.","status":"VERIFICATION","status_url":"u"}`}}, "normalized", 1},
		"domain not a name": {stubRegistrar{create: answer{http.StatusCreated,
			`{"id":"x","domain":"not a name","status":"VERIFICATION","status_url":"u"}`}}, "not a valid name", 1},

		"status not found":    {stubRegistrar{status: answer{http.StatusNotFound, notFound}}, "HTTP 404 not_found", 2},
		"status not json":     {stubRegistrar{status: answer{http.StatusOK, `agent`}}, "not the expected JSON", 2},
		"status other id":     {stubRegistrar{status: answer{http.StatusOK, replace(base, `"id":"`+stubFQDN+`"`, `"id":"other"`)}}, `id "other"`, 2},
		"status other domain": {stubRegistrar{status: answer{http.StatusOK, replace(base, `"domain":"`+stubFQDN+`"`, `"domain":"other.agents.test"`)}}, `domain "other.agents.test"`, 2},
		"status wrong status": {stubRegistrar{status: answer{http.StatusOK, replace(base, `"status":"VERIFICATION"`, `"status":"READY"`)}}, `status "READY"`, 2},
		"status no protocol":  {stubRegistrar{status: answer{http.StatusOK, replace(base, `"protocolStatus":{"state":"PROVISIONING","lastTransitionAt":"2026-10-14T12:00:00Z"},`, ``)}}, "no protocolStatus", 2},
		"status wrong state":  {stubRegistrar{status: answer{http.StatusOK, replace(base, `"state":"PROVISIONING"`, `"state":"ACTIVE"`)}}, `state "ACTIVE"`, 2},
		"unknown found":       {stubRegistrar{unknown: answer{http.StatusOK, provisioning}}, "HTTP 200", 2},
		"unknown other code":  {stubRegistrar{unknown: answer{http.StatusNotFound, `{"error":"gone","message":"no"}`}}, `code "gone"`, 2},
		"unknown not json":    {stubRegistrar{unknown: answer{http.StatusNotFound, `missing`}}, "not the expected JSON", 2},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			status, out := runCore(t, tc.stub.target(t), registerTags)
			assert.Equalf(t, 1, status, "report:\n%s", out)
			assert.Contains(t, out, tc.detail)
			assert.Contains(t, out, fmt.Sprintf("3 scenarios (%d passed, %d failed)", tc.passed, 3-tc.passed))
		})
	}
}

// TestRegisterEntity: the runner reads the governance_id from the status
// and asks for an agent of that name; a registry that creates it fails,
// as does a status that names no governance_id.
func TestRegisterEntity(t *testing.T) {
	stub := &stubRegistrar{}
	status, out := runCore(t, stub.target(t), "@register-entity")
	require.Equalf(t, 0, status, "report:\n%s", out)
	assert.Contains(t, out, "1 scenarios (1 passed)")
	require.Len(t, stub.bodies, 2, "the registration and then the entity's name")
	var second createRequest
	require.NoError(t, json.Unmarshal(stub.bodies[1], &second))
	assert.Equal(t, stubEntity, second.Domain, "the second registration asks for the governance_id")

	cases := map[string]struct {
		stub   stubRegistrar
		detail string
	}{
		"created":          {stubRegistrar{lenient: true}, "HTTP 201, want 400"},
		"no governance_id": {stubRegistrar{status: answer{http.StatusOK, replace(provisioning, `,"governance_id":"`+stubEntity+`"`, ``)}}, "no publication_config.governance_id to register"},
		"no status":        {stubRegistrar{status: answer{http.StatusNotFound, `{"error":"not_found","message":"no"}`}}, "HTTP 404 not_found: no, want 200"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			status, out := runCore(t, tc.stub.target(t), "@register-entity")
			assert.Equalf(t, 1, status, "report:\n%s", out)
			assert.Contains(t, out, tc.detail)
		})
	}
}

const apexTags = "@apex"

// TestRegisterApex: told a zone with --apex-zone, the runner registers
// its name and reads the status and the key document under it; the
// stub answers every registration with its one name, so telling the
// runner that name is the passing shape. Without the flag the scenario
// is skipped; a registry that refuses the name, or creates another,
// fails.
func TestRegisterApex(t *testing.T) {
	stub := &stubRegistrar{apexZone: "A1B2.Agents.Test."}
	status, out := runCore(t, stub.target(t), apexTags)
	require.Equalf(t, 0, status, "report:\n%s", out)
	assert.Contains(t, out, "1 scenarios (1 passed)")
	require.Len(t, stub.bodies, 1, "the apex is registered once")
	var req createRequest
	require.NoError(t, json.Unmarshal(stub.bodies[0], &req))
	assert.Equal(t, stubFQDN, req.Domain, "the zone is asked for in its normalised form")
	assert.Contains(t, stub.hosts, stubFQDN, "the key document is fetched on the apex host")

	t.Run("skipped without the flag", func(t *testing.T) {
		stub := &stubRegistrar{}
		status, out := runCore(t, stub.target(t), apexTags)
		assert.Equalf(t, 0, status, "report:\n%s", out)
		assert.Contains(t, out, "8 steps (1 passed, 7 skipped)", "godog counts a skipped scenario as passed and its steps as skipped")
		assert.Empty(t, stub.bodies, "nothing was registered")
	})

	cases := map[string]struct {
		stub   stubRegistrar
		detail string
	}{
		"refused":        {stubRegistrar{apexZone: "other.test"}, "HTTP 400"},
		"another name":   {stubRegistrar{apexZone: "x." + stubZone}, `domain "` + stubFQDN + `", want "x.` + stubZone + `" as --apex-zone names it`},
		"not published":  {stubRegistrar{apexZone: stubFQDN, status: answer{http.StatusOK, replace(provisioning, `"dns_published":true`, `"dns_published":false`)}}, `dns_published "false", want "true"`},
		"not a DNS name": {stubRegistrar{apexZone: "not a zone"}, "is not a DNS name"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			status, out := runCore(t, tc.stub.target(t), apexTags)
			assert.Equalf(t, 1, status, "report:\n%s", out)
			assert.Contains(t, out, tc.detail)
		})
	}
}

const statusServiceTags = "@status-service,@status-service-unknown"

// TestStatusServicePasses checks the passing shape of both status
// document scenarios and that the runner fetched where the status
// pointed, on the host the URL names, and swapped the name for the
// unknown agent's.
func TestStatusServicePasses(t *testing.T) {
	stub := &stubRegistrar{}
	status, out := runCore(t, stub.target(t), statusServiceTags)
	require.Equalf(t, 0, status, "report:\n%s", out)
	assert.Contains(t, out, "2 scenarios (2 passed)")
	assert.Contains(t, stub.hosts, "registry.test", "the document is fetched on the host the URL names")
	assert.Equal(t, "no-such-agent.invalid", stub.documentFor, "the unknown name replaces the agent's")
}

// TestStatusServiceFails gives the registry one wrong answer at a time
// and checks the run fails with a detail naming the fault, while the
// scenario that does not read that answer still passes.
func TestStatusServiceFails(t *testing.T) {
	future := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	cases := map[string]struct {
		stub   stubRegistrar
		detail string
		passed int
	}{
		"status not found": {stubRegistrar{status: answer{http.StatusNotFound, notFound}}, "HTTP 404 not_found", 0},
		"no status_url":    {stubRegistrar{status: answer{http.StatusOK, replace(provisioning, `,"status_url":"`+statusURL+`"`, ``)}}, "no publication_config.status_url", 0},
		"relative status_url": {stubRegistrar{status: answer{http.StatusOK, replace(provisioning, statusURL, statusDir+stubFQDN)}},
			`"` + statusDir + stubFQDN + `" is not a URL the runner can fetch`, 0},
		"document missing":   {stubRegistrar{document: answer{http.StatusNotFound, notFound}}, "returned HTTP 404 not_found: no agent at this name, want 200", 1},
		"wrong content type": {stubRegistrar{documentType: "text/html"}, `Content-Type "text/html", want application/json`, 1},
		"not json":           {stubRegistrar{document: answer{http.StatusOK, `provisioning`}}, "not JSON", 1},
		"no state":           {stubRegistrar{document: answer{http.StatusOK, replace(document, `"state":"PROVISIONING",`, ``)}}, "missing state", 1},
		"unknown state":      {stubRegistrar{document: answer{http.StatusOK, replace(document, `PROVISIONING`, `VERIFICATION`)}}, `unknown agent status state "VERIFICATION"`, 1},
		"other state":        {stubRegistrar{document: answer{http.StatusOK, replace(document, `PROVISIONING`, `ACTIVE`)}}, `state "ACTIVE", want "PROVISIONING"`, 1},
		"no lastTransitionAt": {stubRegistrar{document: answer{http.StatusOK, replace(document, `,"lastTransitionAt":"2026-10-14T12:00:00Z"`, ``)}},
			"missing lastTransitionAt", 1},
		"lastTransitionAt not a time": {stubRegistrar{document: answer{http.StatusOK, replace(document, `2026-10-14T12:00:00Z`, `yesterday`)}}, "not a status document", 1},
		"lastTransitionAt in the future": {stubRegistrar{document: answer{http.StatusOK, replace(document, `2026-10-14T12:00:00Z`, future)}},
			"lastTransitionAt " + future + ", which is in the future", 1},
		"reason while provisioning": {stubRegistrar{document: answer{http.StatusOK, replace(document, `"state":"PROVISIONING",`, `"state":"PROVISIONING","revocationReason":"keyCompromise",`)}},
			"a revocationReason for an agent in state PROVISIONING", 1},
		"unknown found":      {stubRegistrar{unknown: answer{http.StatusOK, document}}, "HTTP 200", 1},
		"unknown other code": {stubRegistrar{unknown: answer{http.StatusNotFound, `{"error":"gone","message":"no"}`}}, `code "gone"`, 1},
		"unknown not json":   {stubRegistrar{unknown: answer{http.StatusNotFound, `missing`}}, "not the expected JSON", 1},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			status, out := runCore(t, tc.stub.target(t), statusServiceTags)
			assert.Equalf(t, 1, status, "report:\n%s", out)
			assert.Contains(t, out, tc.detail)
			assert.Contains(t, out, tally(2, tc.passed))
		})
	}
}

// tally is godog's count line for total scenarios of which passed
// passed, which omits a zero.
func tally(total, passed int) string {
	if passed == 0 {
		return fmt.Sprintf("%d scenarios (%d failed)", total, total)
	}
	return fmt.Sprintf("%d scenarios (%d passed, %d failed)", total, passed, total-passed)
}

// replace swaps one substring of a fixture and fails loudly when the
// fixture does not contain it, so a test never passes by editing nothing.
func replace(s, old, new string) string {
	if !strings.Contains(s, old) {
		panic("fixture does not contain " + old)
	}
	return strings.Replace(s, old, new, 1)
}

const listTags = "@list-agents,@list-agents-page,@list-agents-bad-cursor,@list-agents-bad-limit"

// TestAgentListPasses checks the passing shape of the four list
// scenarios and how the runner read the list: the walk starts at the
// first page with no query, the page scenario registers a second agent
// and reads one agent at a time, following the cursor with the same
// limit, and the refusals send the limit and the cursor as spelled.
func TestAgentListPasses(t *testing.T) {
	stub := &stubRegistrar{distinctNames: true}
	status, out := runCore(t, stub.target(t), listTags)
	require.Equalf(t, 0, status, "report:\n%s", out)
	assert.Contains(t, out, "4 scenarios (4 passed)")
	assert.Len(t, stub.bodies, 3, "one registration for the walk and two for the page scenario")
	assert.Equal(t, []string{
		"/api/v1/agent",
		"/api/v1/agent?limit=1",
		"/api/v1/agent?cursor=" + base64.RawURLEncoding.EncodeToString([]byte("a1b2-2."+stubZone)) + "&limit=1",
		"/api/v1/agent?cursor=not-a-cursor",
		"/api/v1/agent?limit=0",
	}, stub.lists, "a1b2-2 sorts before a1b2, since '-' sorts before '.'")
	assert.Equal(t, []string{stubFQDN, "a1b2-2." + stubZone, "a1b2-3." + stubZone}, stub.registered)

	t.Run("the walk follows the pages to the agent", func(t *testing.T) {
		stub := &stubRegistrar{}
		for i := range 120 {
			stub.registered = append(stub.registered, fmt.Sprintf("0%03d.%s", i, stubZone)) // sorts before a1b2
		}
		status, out := runCore(t, stub.target(t), "@list-agents")
		require.Equalf(t, 0, status, "report:\n%s", out)
		assert.Contains(t, out, "1 scenarios (1 passed)")
		assert.Len(t, stub.lists, 3, "fifty a page: the agent is on the third")
	})
}

// TestAgentListFails gives the registry one wrong page at a time and
// checks the run fails with a detail naming the fault, while the two
// refusal scenarios, which the page never reaches, still pass.
func TestAgentListFails(t *testing.T) {
	cursor := base64.RawURLEncoding.EncodeToString([]byte(stubFQDN))
	cases := map[string]struct {
		list   answer
		detail string
	}{
		"wrong status":        {answer{http.StatusInternalServerError, `{"error":"internal","message":"stub"}`}, "GET /api/v1/agent returned HTTP 500 internal: stub, want 200"},
		"not json":            {answer{http.StatusOK, `agents`}, "body is not the expected JSON"},
		"no agents":           {answer{http.StatusOK, `{"items":[]}`}, "returned no agents list"},
		"agents not a list":   {answer{http.StatusOK, `{"agents":{}}`}, "returned agents that is not a list"},
		"entry not an object": {answer{http.StatusOK, `{"agents":["` + stubFQDN + `"]}`}, "returned agents[0] that is not an object"},
		"entry without id":    {answer{http.StatusOK, `{"agents":[` + replace(listEntry, `"id":"`+stubFQDN+`",`, ``) + `]}`}, "returned agents[0] with no id"},
		"entry without environment": {answer{http.StatusOK, `{"agents":[` + replace(listEntry, `"environment":"",`, ``) + `]}`},
			"returned agents[0] with no environment"},
		"created_at not a time": {answer{http.StatusOK, `{"agents":[` + replace(listEntry, `"created_at":"2026-10-14T12:00:00Z"`, `"created_at":"yesterday"`) + `]}`},
			"returned a page dnsid-go cannot read"},
		"cursor not a string":  {answer{http.StatusOK, `{"agents":[` + otherEntry + `],"next_cursor":5}`}, "returned a next_cursor that is not a non-empty string"},
		"agent on no page":     {answer{http.StatusOK, `{"agents":[]}`}, "the agent " + stubFQDN + " is on none of the 1 pages of /api/v1/agent"},
		"walk that never ends": {answer{http.StatusOK, `{"agents":[` + otherEntry + `],"next_cursor":"` + cursor + `"}`}, "still had a next_cursor after 200 pages"},
		"limit ignored":        {answer{http.StatusOK, `{"agents":[` + otherEntry + `,` + otherEntry + `],"next_cursor":"` + cursor + `"}`}, "GET /api/v1/agent?limit=1 returned 2 agents, want 1"},
		"no cursor on a first page that is not the last": {answer{http.StatusOK, `{"agents":[` + otherEntry + `]}`},
			"GET /api/v1/agent?limit=1 returned no next_cursor, want one since more agents exist"},
		"entry with another status": {answer{http.StatusOK, `{"agents":[` + replace(listEntry, `"status":"VERIFICATION"`, `"status":"READY"`) + `]}`},
			`the list entry for ` + stubFQDN + ` has status "READY", want "VERIFICATION"`},
		"entry with another domain": {answer{http.StatusOK, `{"agents":[` + replace(listEntry, `"domain":"`+stubFQDN+`"`, `"domain":"other.agents.test"`) + `]}`},
			`the list entry for ` + stubFQDN + ` has domain "other.agents.test", want "` + stubFQDN + `" as registered`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			stub := &stubRegistrar{list: tc.list, distinctNames: true}
			status, out := runCore(t, stub.target(t), listTags)
			assert.Equalf(t, 1, status, "report:\n%s", out)
			assert.Contains(t, out, tc.detail)
			assert.Contains(t, out, tally(4, 2))
		})
	}

	t.Run("the next page repeats the first", func(t *testing.T) {
		// The stub pages its registrations; told to ignore the cursor, it
		// answers the first page again.
		stub := &stubRegistrar{distinctNames: true}
		target := stub.target(t)
		target.BaseURL = repeatFirstPage(t, target.BaseURL)
		status, out := runCore(t, target, "@list-agents-page")
		assert.Equalf(t, 1, status, "report:\n%s", out)
		assert.Contains(t, out, `returned agent "a1b2-2.`+stubZone+`" again, which the previous page listed`)
	})
	t.Run("a refusal that is not 400", func(t *testing.T) {
		stub := &stubRegistrar{}
		target := stub.target(t)
		target.BaseURL = acceptEveryQuery(t, target.BaseURL)
		status, out := runCore(t, target, "@list-agents-bad-cursor,@list-agents-bad-limit")
		assert.Equalf(t, 1, status, "report:\n%s", out)
		assert.Contains(t, out, "GET /api/v1/agent?cursor=not-a-cursor returned HTTP 200, want 400")
		assert.Contains(t, out, "GET /api/v1/agent?limit=0 returned HTTP 200, want 400")
	})
}

// repeatFirstPage proxies to the stub with the cursor dropped from every
// list request, so each page is the first.
func repeatFirstPage(t *testing.T, upstream string) string {
	t.Helper()
	return proxyQuery(t, upstream, func(q url.Values) { q.Del("cursor") })
}

// acceptEveryQuery proxies to the stub with the query dropped from every
// list request, so a bad limit or cursor is answered like none.
func acceptEveryQuery(t *testing.T, upstream string) string {
	t.Helper()
	return proxyQuery(t, upstream, func(q url.Values) { q.Del("cursor"); q.Del("limit") })
}

// proxyQuery is a server in front of upstream that lets edit change the
// query of a GET on the list route and passes everything else through.
func proxyQuery(t *testing.T, upstream string, edit func(url.Values)) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := *r.URL
		if r.Method == http.MethodGet && u.Path == "/api/v1/agent" {
			q := u.Query()
			edit(q)
			u.RawQuery = q.Encode()
		}
		proxy, err := http.NewRequestWithContext(r.Context(), r.Method, upstream+u.RequestURI(), r.Body)
		if !assert.NoError(t, err) {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		proxy.Host, proxy.Header = r.Host, r.Header
		resp, err := http.DefaultTransport.RoundTrip(proxy)
		if !assert.NoError(t, err) {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for k, v := range resp.Header {
			w.Header()[k] = v
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// TestAgentRegisterPrecondition checks that a registry refusing with
// self_managed_disabled skips the rest of the scenario that registers
// and of the one whose Given registers, and fails neither. godog counts
// a scenario with skipped steps as passed; the steps line shows them.
func TestAgentRegisterPrecondition(t *testing.T) {
	stub := &stubRegistrar{create: answer{http.StatusForbidden, `{"error":"self_managed_disabled","message":"managed agents only"}`}}
	status, out := runCore(t, stub.target(t), registerTags)
	assert.Equalf(t, 0, status, "report:\n%s", out)
	assert.Contains(t, out, "3 scenarios (3 passed)")
	assert.Contains(t, out, "10 steps (6 passed, 4 skipped)")
}

// stubIssuance is the stub's one preparation: the entry as prepared, and
// the countersigned entry once accepted with its index in the stub's log.
type stubIssuance struct {
	prepared []byte
	entry    []byte
	index    uint64
}

// The error answers of the log write routes.
const (
	preparationNotFound = `{"error":"preparation_not_found","message":"prepare the entry first"}`
	preparationMismatch = `{"error":"preparation_mismatch","message":"the bytes differ from the preparation"}`
	invalidEntry        = `{"error":"invalid_entry","message":"not an entry"}`
	signatureInvalid    = `{"error":"signature_invalid","message":"a signature does not verify"}`
)

// keyProvider loads a private key fixture of the runner's copy as the
// dnsid.KeyProvider that signs with it. Its kid is the file's, or the
// key's thumbprint when the file carries none.
func keyProvider(t *testing.T, name string) *dnsid.LocalKeyProvider {
	t.Helper()
	kp, err := dnsid.NewLocalKeyProvider(filepath.Join("testdata", "keys", name+".json"))
	require.NoError(t, err)
	return kp
}

// servedKey is the registered operational key as the stub serves it,
// completed with a kid and an alg, parsed.
func (s *stubRegistrar) servedKey() (jwk.Key, error) {
	doc, err := s.servedJWKS()
	if err != nil {
		return nil, err
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal([]byte(doc), &set); err != nil || len(set.Keys) != 1 {
		return nil, fmt.Errorf("the served JWKS holds %d keys", len(set.Keys))
	}
	return jwk.ParseKey(set.Keys[0])
}

// prepareIssuance builds the ISSUANCE entry the stub prepares for its
// agent, signed by its entity key, the way a registry does.
func (s *stubRegistrar) prepareIssuance(t *testing.T, lr string) ([]byte, error) {
	t.Helper()
	operational, err := s.servedKey()
	if err != nil {
		return nil, err
	}
	domain := stubFQDN
	if s.prepareFor != "" {
		domain = s.prepareFor
	}
	return issuanceEntry(t, lr, domain, stubEntity, operational, keyProvider(t, "ed25519-a-private"), nil)
}

// issuanceEntry builds an ISSUANCE entry for domain in the stream lr
// under the entity key, signed by it, and countersigned by operational
// when a provider is given: the bytes a registry prepares, or the entry
// as it sits in the log. The ku it carries is the operational key given.
func issuanceEntry(t *testing.T, lr, domain, governance string, operational jwk.Key, entity, countersigner dnsid.KeyProvider) ([]byte, error) {
	t.Helper()
	client, err := c2sptlog.New(lr)
	if err != nil {
		return nil, err
	}
	prepared, err := client.PrepareEvent(dnsidlog.LogEvent{
		Type:                        dnsidlog.LogEventIssuance,
		Domain:                      domain,
		Timestamp:                   time.Now().UTC().Truncate(time.Second),
		GovernanceID:                governance,
		InitialOperationalPublicKey: operational,
		InitialEntityPublicKey:      entity.JWK(),
	})
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	if prepared, err = client.SignPreparedEvent(ctx, prepared, c2sptlog.SignerEntity, entity); err != nil {
		return nil, err
	}
	if countersigner == nil {
		return prepared.Bytes()
	}
	if prepared, err = client.SignPreparedEvent(ctx, prepared, c2sptlog.SignerOperationalCountersignature, countersigner); err != nil {
		return nil, err
	}
	return client.PreparedEntryBytes(ctx, prepared)
}

// registerIssuance mounts the log write routes on the API mux: prepare
// answers the entry the stub builds, the same bytes on every later call,
// and events checks a submission against
// the preparation as a registry does, appends it to the stub's log, flips
// the agent to active and answers 202 submitting, then 200 accepted to
// the same bytes. The fields pick the failing shapes.
func (s *stubRegistrar) registerIssuance(t *testing.T, api *http.ServeMux, write func(http.ResponseWriter, answer)) {
	t.Helper()
	lr := logRef
	if s.otherLogRef {
		lr = "c2sp-tlog:public:https://other.test/log#" + stubStream
	}
	api.HandleFunc("POST /api/v1/agent/{fqdn}/tlog/issuance/prepare", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("fqdn") != stubFQDN {
			write(w, s.unknown)
			return
		}
		if s.prepare.status != 0 {
			write(w, s.prepare)
			return
		}
		if s.issuance != nil {
			write(w, answer{cmp.Or(s.replayStatus, http.StatusOK), string(s.issuance.prepared)})
			return
		}
		prepared, err := s.prepareIssuance(t, lr)
		if !assert.NoError(t, err) {
			write(w, answer{http.StatusInternalServerError, `{"error":"internal","message":"stub"}`})
			return
		}
		s.issuance = &stubIssuance{prepared: prepared}
		write(w, answer{http.StatusCreated, string(prepared)})
	})
	api.HandleFunc("POST /api/v1/agent/{fqdn}/tlog/events", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("fqdn") != stubFQDN {
			write(w, s.unknown)
			return
		}
		if s.events.status != 0 {
			write(w, s.events)
			return
		}
		entry, err := io.ReadAll(r.Body)
		if !assert.NoError(t, err) {
			write(w, answer{http.StatusBadRequest, badRequest})
			return
		}
		sum := sha256.Sum256(entry)
		result := func(status int, index uint64) {
			write(w, answer{status, `{"state":"accepted","entry_hash":"` + hex.EncodeToString(sum[:]) + `","index":` + strconv.FormatUint(index, 10) + `,"lr":"` + lr + `@` + strconv.FormatUint(index, 10) + `"}`})
		}
		submitting := func() {
			write(w, answer{http.StatusAccepted, `{"state":"submitting","entry_hash":"` + hex.EncodeToString(sum[:]) + `"}`})
		}
		if s.issuance == nil {
			if s.acceptAnything {
				s.issuance = &stubIssuance{}
				s.issuance.entry, s.issuance.index, s.activated = entry, uint64(len(s.tlog.entries)), true
				s.tlog.entries = append(s.tlog.entries, entry)
				submitting()
				return
			}
			write(w, answer{http.StatusNotFound, preparationNotFound})
			return
		}
		if s.issuance.entry != nil {
			switch {
			case !bytes.Equal(entry, s.issuance.entry):
				write(w, answer{http.StatusUnprocessableEntity, preparationMismatch})
			case s.replayDiffers:
				s.replays++
				result(http.StatusOK, 8+s.replays)
			case s.replayAppends:
				s.tlog.entries = append(s.tlog.entries, entry)
				result(http.StatusOK, s.issuance.index)
			default:
				result(http.StatusOK, s.issuance.index)
			}
			return
		}
		client, err := c2sptlog.New(lr)
		if !assert.NoError(t, err) {
			write(w, answer{http.StatusInternalServerError, `{"error":"internal","message":"stub"}`})
			return
		}
		submitted, err := client.ParsePreparedEvent(entry)
		if err != nil {
			write(w, answer{http.StatusUnprocessableEntity, cmp.Or(s.invalidEntry, invalidEntry)})
			return
		}
		prepared, err := client.ParsePreparedEvent(s.issuance.prepared)
		if !assert.NoError(t, err) {
			write(w, answer{http.StatusInternalServerError, `{"error":"internal","message":"stub"}`})
			return
		}
		if !bytes.Equal(prepared.SignedBytes(), submitted.SignedBytes()) && !s.acceptTampered {
			write(w, answer{http.StatusUnprocessableEntity, preparationMismatch})
			return
		}
		if _, err := client.PreparedEntryBytes(r.Context(), submitted); err != nil && !s.acceptTampered {
			write(w, answer{http.StatusUnprocessableEntity, signatureInvalid})
			return
		}
		s.issuance.entry, s.issuance.index, s.activated = entry, uint64(len(s.tlog.entries)), true
		s.tlog.entries = append(s.tlog.entries, entry)
		submitting()
	})
}
