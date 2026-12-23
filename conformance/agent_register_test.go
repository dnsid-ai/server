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

package conformance_test

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/conformance"
	"github.com/dnsid-ai/server/conformance/conformancetest"
	dnsidcrypto "github.com/dnsid-ai/server/crypto"
)

// createRequest is the registration body as the stub sees it.
type createRequest struct {
	FQDN      string         `json:"fqdn"`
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
	stubZone       = "agents.test"
	stubEntity     = "example.test"
	stubFQDN       = "a1b2." + stubZone
	jwksPath       = "/.well-known/jwks.json"
	jwksURL        = "https://" + stubFQDN + jwksPath
	entityKeyPath  = "/.well-known/dnsid/entity.jwks"
	entityKeyURL   = "https://" + stubEntity + entityKeyPath
	statusDir      = "/.well-known/dnsid/status/"
	document       = `{"state":"PROVISIONING","lastTransitionAt":"2026-10-14T12:00:00Z"}`
	notFound       = `{"error":"not_found","message":"no agent at this name"}`
	noDocument     = `{"error":"not_found","message":"no such document on this host"}`
	statusURL      = "https://registry.test/.well-known/dnsid/status/" + stubFQDN
	stubStream     = "c3R1Yi1zdHJlYW0tMQ"
	logRef         = "c2sp-tlog:public:" + stubTLogPrefix + "#" + stubStream
	agentName      = `"fqdn":"` + stubFQDN + `","fqdn_display":"` + stubFQDN + `","zone":"` + stubZone + `","stream_id":"` + stubStream + `"`
	agentRecord    = `"record":{"v":"dnsid-draft-01","ku":"` + jwksURL + `","ek":"` + entityKeyURL + `","su":"` + statusURL + `","lr":"` + logRef + `","gi":"` + stubEntity + `"}`
	provisioning   = `{` + agentName + `,"state":"PROVISIONING","last_transition_at":"2026-10-14T12:00:00Z","created_at":"2026-10-14T12:00:00Z",` + agentRecord + `,"dns":"none","pending_entries":[]}`
	created        = provisioning
	ready          = `{` + agentName + `,"state":"ACTIVE","last_transition_at":"2026-10-14T12:01:00Z","created_at":"2026-10-14T12:00:00Z",` + agentRecord + `,"dns":"published","pending_entries":[]}`
	activeDocument = `{"state":"ACTIVE","lastTransitionAt":"2026-10-14T12:01:00Z"}`
	badRequest     = `{"error":"bad_request","message":"the body is not the request shape"}`
	invalidCursor  = `{"error":"invalid_cursor","message":"not a token this registry issued"}`
	listEntry      = provisioning
	otherEntry     = `{"fqdn":"other.agents.test","fqdn_display":"other.agents.test","zone":"agents.test","stream_id":"b3RoZXI","state":"PROVISIONING","last_transition_at":"2026-10-14T12:00:00Z","created_at":"2026-10-14T12:00:00Z","record":{},"dns":"none","pending_entries":[]}`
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
	distinctNames   bool                   // name the n-th registration a1b2-n rather than all of them stubFQDN
	registered      []string               // every name a registration answered with, in order
	list            answer                 // every page of the list that passes the query checks, when set
	lists           []string               // the request URI of every list request
	refuse          answer                 // every refused registration, when set
	lenient         bool                   // accept every registration
	apexZone        string                 // --apex-zone for the run; the stub registers it like any name
	status          answer                 // the registered agent's status
	unknown         answer                 // any other agent's status
	anyHost         bool                   // serve the documents on every host, as a registry that ignores Host would
	exactHost       bool                   // serve them on the name as registered only, sending every other spelling to the API
	front           *conformancetest.Front // the TLS front specTarget puts before the stub
	jwks            answer                 // the operational key document, built from the registered key when zero
	jwksEdit        func(key map[string]any)
	jwksContentType string
	entityJWKS      answer        // the entity key document, the ed25519-a fixture when zero
	entityHosts     []string      // the hosts the entity key document is served on; nil means every API host
	entityIsAgent   bool          // serve the registered operational key as the entity key
	document        answer        // the registered agent's status document
	documentType    string        // its Content-Type
	documentFor     string        // the name the last status document request named
	tlog            *stubTLog     // the log under the API's host; an empty one when nil
	active          answer        // the agent's status once activated, ready when zero
	activeDocument  answer        // its status document once activated
	prepare         answer        // the prepare route's answer, the registration's entry when zero
	noEntry         bool          // register without an issuance_entry
	carried         string        // the registration's issuance_entry, the prepared entry in base64 when empty
	entryAt         time.Time     // the prepared entry's timestamp, the status's created_at when zero
	events          answer        // the events route's answer, built from the submission when zero
	otherLogRef     bool          // prepare an entry for a stream other than the published one
	prepareFor      string        // prepare an entry for this name instead of the agent's
	acceptTampered  bool          // accept a submission whose signatures do not verify
	invalidEntry    string        // the 422 body for a submission that is no entry, invalidEntry when empty
	replayDiffers   bool          // answer each replay with another result
	replays         uint64        // how many replays the events route answered
	replayAppends   bool          // append the entry again on a replay
	issuance        *stubIssuance // the agent's preparation, made at the registration
	activated       bool          // whether the events route accepted the entry
	released        []string      // the lifecycle route of every revoke and cancel, in order
	got             createRequest
	bodies          [][]byte // every registration body, as received
	gotHost         string   // the last host a request for the agent's documents came in on
	hosts           []string // the Host header of every request, as sent
}

// registrationStatus judges a registration body the way the registry
// does and returns 0 to create the agent, 400 for a body it cannot use
// The key must be a public Ed25519 JWK for signing whose point is
// canonical and not of small order, an fqdn a name under the zone, and
// a capabilities URL https with no fragment.
func registrationStatus(raw []byte) int {
	var req struct {
		FQDN            string          `json:"fqdn"`
		DisplayName     string          `json:"display_name"`
		CapabilitiesURL string          `json:"capabilities_url"`
		PublicKey       json.RawMessage `json:"public_key"`
	}
	strict := json.NewDecoder(bytes.NewReader(raw))
	strict.DisallowUnknownFields()
	if err := strict.Decode(&req); err != nil {
		return http.StatusBadRequest
	}
	if name, err := dnsid.NormalizeFQDN(req.FQDN); err != nil || !strings.HasSuffix(name, "."+stubZone) {
		return http.StatusBadRequest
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
	if use, ok := key.KeyUsage(); ok && use != string(jwk.ForSignature) {
		return http.StatusBadRequest
	}
	if _, err := dnsidcrypto.KeyAlgorithm(key); err != nil {
		return http.StatusBadRequest
	}
	return 0
}

// completeJWK returns members, a public JWK's, with its RFC 7638
// thumbprint as kid and its algorithm as alg when it carries none, as the
// registry completes a key.
func completeJWK(members map[string]any) (map[string]any, error) {
	raw, err := json.Marshal(members)
	if err != nil {
		return nil, err
	}
	key, err := jwk.ParseKey(raw)
	if err != nil {
		return nil, err
	}
	alg, err := dnsidcrypto.KeyAlgorithm(key)
	if err != nil {
		return nil, err
	}
	out := make(map[string]any, len(members)+2)
	for k, v := range members {
		out[k] = v
	}
	if kid, _ := out["kid"].(string); kid == "" {
		if out["kid"], err = dnsidcrypto.Thumbprint(key); err != nil {
			return nil, err
		}
	}
	if _, ok := out["alg"]; !ok {
		out["alg"] = alg.String()
	}
	return out, nil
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
// registered key: the JWK as sent, completed as completeJWK does.
func (s *stubRegistrar) servedJWKS() (string, error) {
	key := make(map[string]any, len(s.got.PublicKey)+2)
	for k, v := range s.got.PublicKey {
		key[k] = v
	}
	completed, err := completeJWK(s.got.PublicKey)
	if err != nil {
		return "", err
	}
	for k, v := range completed {
		key[k] = v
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
	api.HandleFunc("POST /v2/agent", func(w http.ResponseWriter, r *http.Request) {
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
		body := strings.ReplaceAll(s.create.body, stubFQDN, name)
		// A key the stub cannot parse, which a lenient stub registers,
		// gets no entry.
		if prepared, err := s.prepareIssuance(t); err == nil && s.create.status == http.StatusCreated {
			s.issuance = &stubIssuance{prepared: prepared}
			if !s.noEntry {
				carried := cmp.Or(s.carried, base64.StdEncoding.EncodeToString(prepared))
				body = strings.TrimSuffix(body, "}") + `,"issuance_entry":"` + carried + `"}`
			}
		}
		write(w, answer{s.create.status, body})
	})
	// The list pages the registered names in name order, or in reverse
	// under desc, limit at a time; every agent shares one created_at, so
	// a created_at sort is the same order. The token is the sort, the
	// order and the last name of the previous page, encoded; a limit
	// outside 1 to 200, a token for another sort or order, fqdn with a
	// time sort or with next, and a parameter the route does not take
	// are refused.
	api.HandleFunc("GET /v2/agent", func(w http.ResponseWriter, r *http.Request) {
		s.lists = append(s.lists, r.URL.RequestURI())
		query := r.URL.Query()
		for name := range query {
			if !slices.Contains(listParams, name) {
				write(w, answer{http.StatusBadRequest, badRequest})
				return
			}
		}
		limit := 50
		if v := query.Get("limit"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > 200 {
				write(w, answer{http.StatusBadRequest, badRequest})
				return
			}
			limit = n
		}
		sort, order := cmp.Or(query.Get("sort"), "fqdn"), cmp.Or(query.Get("order"), "asc")
		from, hasFrom := query["fqdn"]
		_, hasNext := query["next"]
		if hasFrom && (sort != "fqdn" || hasNext) {
			write(w, answer{http.StatusBadRequest, badRequest})
			return
		}
		names := slices.Compact(slices.Sorted(slices.Values(s.registered)))
		if order == "desc" {
			slices.Reverse(names)
		}
		before := func(a, b string) bool { return a < b == (order == "asc") && a != b }
		start := 0
		if hasNext {
			raw, err := base64.RawURLEncoding.DecodeString(query.Get("next"))
			prefix := sort + "|" + order + "|"
			after, ok := strings.CutPrefix(string(raw), prefix)
			if err != nil || !ok || !slices.Contains(s.registered, after) {
				write(w, answer{http.StatusBadRequest, invalidCursor})
				return
			}
			for start < len(names) && !before(after, names[start]) {
				start++
			}
		}
		if hasFrom {
			for start < len(names) && before(names[start], from[0]) {
				start++
			}
		}
		if s.list.status != 0 {
			write(w, s.list)
			return
		}
		entries := []json.RawMessage{}
		page := map[string]any{"agents": &entries}
		for i, name := range names[start:] {
			if len(entries) == limit {
				last := names[start+i-1]
				page["next_token"] = base64.RawURLEncoding.EncodeToString([]byte(sort + "|" + order + "|" + last))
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
	api.HandleFunc("GET /v2/agent/{fqdn}/status", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("fqdn") != stubFQDN {
			write(w, s.unknown)
			return
		}
		if s.activated {
			write(w, s.withHead(s.active))
			return
		}
		write(w, s.status)
	})
	// Revoke is refused until an entry is submitted, as the registry does.
	api.HandleFunc("POST /v2/agent/{fqdn}/revoke", func(w http.ResponseWriter, r *http.Request) {
		s.released = append(s.released, "revoke")
		if !s.activated {
			write(w, answer{http.StatusConflict, `{"error":"wrong_state","message":"stub"}`})
			return
		}
		write(w, answer{http.StatusOK, `{"fqdn":"` + stubFQDN + `","state":"REVOKED","dns":"pending"}`})
	})
	api.HandleFunc("POST /v2/agent/{fqdn}/cancel", func(w http.ResponseWriter, r *http.Request) {
		s.released = append(s.released, "cancel")
		write(w, answer{http.StatusOK, `{"fqdn":"` + stubFQDN + `","state":"CANCELLED"}`})
	})
	s.registerIssuance(t, api, write)
	// The entity key is one for the registry, served on every host that
	// reaches the API unless the stub is told which hosts carry it. Its
	// private half signs the stub's record.
	entityKey := fixture(t, "ed25519-a")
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
			w.Header().Set("Cache-Control", "no-cache")
			write(w, s.activeDocument)
			return
		}
		write(w, s.document)
	})
	docs.HandleFunc("GET "+jwksPath, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", s.jwksContentType)
		w.Header().Set("Cache-Control", "no-cache")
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
	return conformance.Target{BaseURL: srv.URL, HTTPClient: srv.Client(), Zone: stubZone, ApexZone: s.apexZone}
}

const registerTags = "@register,@status-provisioning,@status-unknown"

// TestAgentRegisterPasses checks the passing shape and that the runner
// played the agent: it named the agent at a random label under --zone,
// sent an Ed25519 public JWK, and read the status back under the name it
// was given.
func TestAgentRegisterPasses(t *testing.T) {
	stub := &stubRegistrar{}
	status, out := runCore(t, stub.target(t), registerTags)
	require.Equalf(t, 0, status, "report:\n%s", out)
	assert.Contains(t, out, "3 scenarios (3 passed)")
	assert.Contains(t, out, "the runner holds a fresh operational key", "the Background should run")

	req := stub.got
	assert.Regexp(t, `^[0-9a-f]{16}\.`+regexp.QuoteMeta(stubZone)+`$`, req.FQDN, "a random label under --zone")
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
		"no fqdn":          {stubRegistrar{create: answer{http.StatusCreated, replace(created, `"fqdn":"`+stubFQDN+`",`, ``)}}, "no fqdn", 1},
		"no stream_id":     {stubRegistrar{create: answer{http.StatusCreated, replace(created, `,"stream_id":"`+stubStream+`"`, ``)}}, "no stream_id", 1},
		"wrong state":      {stubRegistrar{create: answer{http.StatusCreated, replace(created, `"state":"PROVISIONING"`, `"state":"ACTIVE"`)}}, `state "ACTIVE"`, 2},
		"has status_url":   {stubRegistrar{create: answer{http.StatusCreated, replace(created, `"state":"PROVISIONING"`, `"state":"PROVISIONING","status_url":"u"`)}}, "returned status_url u, want none", 2},
		"fqdn not normalized": {stubRegistrar{create: answer{http.StatusCreated,
			replace(created, `"fqdn":"`+stubFQDN+`"`, `"fqdn":"A.agents.test."`)}}, "normalized", 1},
		"fqdn not a name": {stubRegistrar{create: answer{http.StatusCreated,
			replace(created, `"fqdn":"`+stubFQDN+`"`, `"fqdn":"not a name"`)}}, "not a valid name", 1},

		"status not found":    {stubRegistrar{status: answer{http.StatusNotFound, notFound}}, "HTTP 404 not_found", 2},
		"status not json":     {stubRegistrar{status: answer{http.StatusOK, `agent`}}, "not the expected JSON", 2},
		"status other stream": {stubRegistrar{status: answer{http.StatusOK, replace(base, `"stream_id":"`+stubStream+`"`, `"stream_id":"other"`)}}, `stream_id "other"`, 2},
		"status other fqdn":   {stubRegistrar{status: answer{http.StatusOK, replace(base, `"fqdn":"`+stubFQDN+`"`, `"fqdn":"other.agents.test"`)}}, `fqdn "other.agents.test"`, 2},
		"status no state":     {stubRegistrar{status: answer{http.StatusOK, replace(base, `"state":"PROVISIONING",`, ``)}}, "no state", 2},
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

// TestRegisterEntity: the runner reads the record's gi from the agent
// route and asks for an agent of that name; a registry that creates it
// fails, as does a record that names no gi.
func TestRegisterEntity(t *testing.T) {
	stub := &stubRegistrar{}
	status, out := runCore(t, stub.target(t), "@register-entity")
	require.Equalf(t, 0, status, "report:\n%s", out)
	assert.Contains(t, out, "1 scenarios (1 passed)")
	require.Len(t, stub.bodies, 2, "the registration and then the entity's name")
	var second createRequest
	require.NoError(t, json.Unmarshal(stub.bodies[1], &second))
	assert.Equal(t, stubEntity, second.FQDN, "the second registration asks for the gi")

	cases := map[string]struct {
		stub   stubRegistrar
		detail string
	}{
		"created":   {stubRegistrar{lenient: true}, "HTTP 201, want 400"},
		"no gi":     {stubRegistrar{status: answer{http.StatusOK, replace(provisioning, `,"gi":"`+stubEntity+`"`, ``)}}, "no record.gi to register"},
		"no status": {stubRegistrar{status: answer{http.StatusNotFound, `{"error":"not_found","message":"no"}`}}, "HTTP 404 not_found: no, want 200"},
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
	assert.Equal(t, stubFQDN, req.FQDN, "the zone is asked for in its normalised form")
	assert.Contains(t, stub.hosts, stubFQDN, "the key document is fetched on the apex host")
	assert.Equal(t, []string{"revoke"}, stub.released)

	t.Run("cancelled when nothing was submitted", func(t *testing.T) {
		stub := &stubRegistrar{apexZone: stubFQDN, status: answer{http.StatusOK, replace(provisioning, `"dns":"none"`, `"dns":"published"`)}}
		status, out := runCore(t, stub.target(t), apexTags)
		assert.Equalf(t, 1, status, "report:\n%s", out)
		assert.Equal(t, []string{"revoke", "cancel"}, stub.released)
	})

	t.Run("skipped without the flag", func(t *testing.T) {
		stub := &stubRegistrar{}
		status, out := runCore(t, stub.target(t), apexTags)
		assert.Equalf(t, 0, status, "report:\n%s", out)
		assert.Contains(t, out, "13 steps (1 passed, 12 skipped)", "godog counts a skipped scenario as passed and its steps as skipped")
		assert.Empty(t, stub.bodies, "nothing was registered")
	})

	cases := map[string]struct {
		stub   stubRegistrar
		detail string
	}{
		"refused":         {stubRegistrar{apexZone: "other.test"}, "HTTP 400"},
		"another name":    {stubRegistrar{apexZone: "x." + stubZone}, `fqdn "` + stubFQDN + `", want "x.` + stubZone + `" as --apex-zone names it`},
		"not published":   {stubRegistrar{apexZone: stubFQDN, active: answer{http.StatusOK, replace(ready, `"dns":"published"`, `"dns":"withdrawn"`)}}, `dns "withdrawn", want "published"`},
		"published early": {stubRegistrar{apexZone: stubFQDN, status: answer{http.StatusOK, replace(provisioning, `"dns":"none"`, `"dns":"published"`)}}, `dns "published", want "none"`},
		"not a DNS name":  {stubRegistrar{apexZone: "not a zone"}, "is not a DNS name"},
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
		"no su":            {stubRegistrar{status: answer{http.StatusOK, replace(provisioning, `"su":"`+statusURL+`",`, ``)}}, "no record.su", 0},
		"relative su": {stubRegistrar{status: answer{http.StatusOK, replace(provisioning, statusURL, statusDir+stubFQDN)}},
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

const listTags = "@list-agents,@list-agents-page,@list-agents-sorted,@list-agents-bad-next,@list-agents-next-other-query,@list-agents-fqdn-time-sort,@list-agents-from-then-next,@list-agents-unknown-parameter,@list-agents-bad-limit"

// listParams are the query parameters the list route takes.
var listParams = []string{"limit", "next", "sort", "order", "fqdn", "state", "created_since", "created_before", "transitioned_since", "transitioned_before", "zone", "revocation_reason"}

// stubToken is the stub's next_token after the name last under sort and
// order.
func stubToken(sort, order, last string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(sort + "|" + order + "|" + last))
}

// TestAgentListPasses checks the passing shape of the list scenarios the
// stub can play, and how the runner
// read the list: one row from the agent's name, a token followed with the
// same query, and the refusals sent as spelled.
func TestAgentListPasses(t *testing.T) {
	stub := &stubRegistrar{distinctNames: true}
	status, out := runCore(t, stub.target(t), listTags)
	require.Equalf(t, 0, status, "report:\n%s", out)
	assert.Contains(t, out, "9 scenarios (9 passed)")
	assert.Len(t, stub.bodies, 9, "one registration for the lookup and two for each scenario that pages")
	second := "a1b2-2." + stubZone // sorts before a1b2, since '-' sorts before '.'
	assert.Equal(t, []string{
		"/v2/agent?fqdn=" + stubFQDN + "&limit=1",
		"/v2/agent?limit=1",
		"/v2/agent?limit=1&next=" + stubToken("fqdn", "asc", second),
		"/v2/agent?order=desc&sort=created_at",
		"/v2/agent?next=not-a-token",
		"/v2/agent?limit=1",
		"/v2/agent?limit=1&next=" + stubToken("fqdn", "asc", second) + "&sort=created_at",
		"/v2/agent?fqdn=a.example&sort=created_at",
		"/v2/agent?fqdn=0&limit=1",
		"/v2/agent?limit=1&next=" + stubToken("fqdn", "asc", second),
		"/v2/agent?cursor=abc",
		"/v2/agent?limit=0",
	}, stub.lists)

	t.Run("one request finds the agent among many", func(t *testing.T) {
		stub := &stubRegistrar{}
		for i := range 120 {
			stub.registered = append(stub.registered, fmt.Sprintf("0%03d.%s", i, stubZone)) // sorts before a1b2
		}
		status, out := runCore(t, stub.target(t), "@list-agents")
		require.Equalf(t, 0, status, "report:\n%s", out)
		assert.Contains(t, out, "1 scenarios (1 passed)")
		assert.Len(t, stub.lists, 1)
	})
}

// listFailTags are the scenarios a wrong page fails, beside one refusal
// the page never reaches.
const listFailTags = "@list-agents,@list-agents-page,@list-agents-bad-limit"

// TestAgentListFails gives the registry one wrong page at a time and
// checks the run fails with a detail naming the fault, while the refusal
// scenario, which the page never reaches, still passes.
func TestAgentListFails(t *testing.T) {
	token := stubToken("fqdn", "asc", stubFQDN)
	missing := `does not list ` + stubFQDN + ` with stream_id "` + stubStream + `"`
	cases := map[string]struct {
		list   answer
		detail string
	}{
		"wrong status":        {answer{http.StatusInternalServerError, `{"error":"internal","message":"stub"}`}, "GET /v2/agent?fqdn=" + stubFQDN + "&limit=1 returned HTTP 500 internal: stub, want 200"},
		"not json":            {answer{http.StatusOK, `agents`}, "body is not the expected JSON"},
		"no agents":           {answer{http.StatusOK, `{"items":[]}`}, "returned no agents list"},
		"agents not a list":   {answer{http.StatusOK, `{"agents":{}}`}, "returned agents that is not a list"},
		"entry not an object": {answer{http.StatusOK, `{"agents":["` + stubFQDN + `"]}`}, "returned agents[0] that is not an object"},
		"entry without fqdn":  {answer{http.StatusOK, `{"agents":[` + replace(listEntry, `"fqdn":"`+stubFQDN+`",`, ``) + `]}`}, "returned agents[0] with no fqdn"},
		"entry without zone":  {answer{http.StatusOK, `{"agents":[` + replace(listEntry, `"zone":"`+stubZone+`",`, ``) + `]}`}, "returned agents[0] with no zone"},
		"entry with a null zone": {answer{http.StatusOK, `{"agents":[` + replace(listEntry, `"zone":"`+stubZone+`"`, `"zone":null`) + `]}`},
			"returned agents[0] with zone a null, want a string"},
		"entry without dns": {answer{http.StatusOK, `{"agents":[` + replace(listEntry, `"dns":`, `"dns_state":`) + `]}`}, "returned agents[0] with no dns"},
		"entry without state": {answer{http.StatusOK, `{"agents":[` + replace(listEntry, `"state":"PROVISIONING",`, ``) + `]}`},
			"returned agents[0] with no state"},
		"next_token not a string": {answer{http.StatusOK, `{"agents":[` + otherEntry + `],"next_token":5}`}, "returned a next_token that is not a non-empty string"},
		"agent not on the page":   {answer{http.StatusOK, `{"agents":[]}`}, missing},
		"limit ignored":           {answer{http.StatusOK, `{"agents":[` + otherEntry + `,` + otherEntry + `],"next_token":"` + token + `"}`}, "GET /v2/agent?limit=1 returned 2 agents, want 1"},
		"no next_token on a first page that is not the last": {answer{http.StatusOK, `{"agents":[` + otherEntry + `]}`},
			"GET /v2/agent?limit=1 returned no next_token, want one since more agents exist"},
		"entry with another state": {answer{http.StatusOK, `{"agents":[` + replace(listEntry, `"state":"PROVISIONING"`, `"state":"ACTIVE"`) + `]}`},
			`the list entry for ` + stubFQDN + ` has state "ACTIVE", want "PROVISIONING"`},
		"entry with another stream": {answer{http.StatusOK, `{"agents":[` + replace(listEntry, `"stream_id":"`+stubStream+`"`, `"stream_id":"other"`) + `]}`}, missing},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			stub := &stubRegistrar{list: tc.list, distinctNames: true}
			status, out := runCore(t, stub.target(t), listFailTags)
			assert.Equalf(t, 1, status, "report:\n%s", out)
			assert.Contains(t, out, tc.detail)
			assert.Contains(t, out, tally(3, 1))
		})
	}

	t.Run("the next page repeats the first", func(t *testing.T) {
		// The stub pages its registrations; told to ignore the token, it
		// answers the first page again.
		stub := &stubRegistrar{distinctNames: true}
		target := stub.target(t)
		target.BaseURL = repeatFirstPage(t, target.BaseURL)
		status, out := runCore(t, target, "@list-agents-page")
		assert.Equalf(t, 1, status, "report:\n%s", out)
		assert.Contains(t, out, `returned a1b2-2.`+stubZone+`#`+stubStream+` again, which the previous page listed`)
	})
	t.Run("a page out of order", func(t *testing.T) {
		stub := &stubRegistrar{distinctNames: true}
		target := stub.target(t)
		target.BaseURL = proxyQuery(t, target.BaseURL, func(q url.Values) { q.Del("order") })
		status, out := runCore(t, target, "@list-agents-sorted")
		assert.Equalf(t, 1, status, "report:\n%s", out)
		assert.Contains(t, out, "out of created_at desc order")
	})
	t.Run("a refusal that is not 400", func(t *testing.T) {
		stub := &stubRegistrar{}
		target := stub.target(t)
		target.BaseURL = acceptEveryQuery(t, target.BaseURL)
		status, out := runCore(t, target, "@list-agents-bad-next,@list-agents-fqdn-time-sort,@list-agents-unknown-parameter,@list-agents-bad-limit")
		assert.Equalf(t, 1, status, "report:\n%s", out)
		assert.Contains(t, out, "GET /v2/agent?cursor=abc returned HTTP 200, want 400")
		assert.Contains(t, out, "GET /v2/agent?next=not-a-token returned HTTP 200, want 400")
		assert.Contains(t, out, "GET /v2/agent?fqdn=a.example&sort=created_at returned HTTP 200, want 400")
		assert.Contains(t, out, "GET /v2/agent?limit=0 returned HTTP 200, want 400")
	})
}

// repeatFirstPage proxies to the stub with the token dropped from every
// list request, so each page is the first.
func repeatFirstPage(t *testing.T, upstream string) string {
	t.Helper()
	return proxyQuery(t, upstream, func(q url.Values) { q.Del("next") })
}

// acceptEveryQuery proxies to the stub with the query dropped from every
// list request, so a bad limit, token or combination is answered like
// none.
func acceptEveryQuery(t *testing.T, upstream string) string {
	t.Helper()
	return proxyQuery(t, upstream, func(q url.Values) {
		for k := range q {
			q.Del(k)
		}
	})
}

// proxyQuery is a server in front of upstream that lets edit change the
// query of a GET on the list route and passes everything else through.
func proxyQuery(t *testing.T, upstream string, edit func(url.Values)) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := *r.URL
		if r.Method == http.MethodGet && u.Path == "/v2/agent" {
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

// stubIssuance is the stub's one preparation: the entry as prepared, and
// the countersigned entry once accepted with its index in the stub's log.
type stubIssuance struct {
	prepared []byte
	entry    []byte
	index    uint64
}

// The error answers of the log write routes.
const (
	preparationNotFound = `{"error":"preparation_not_found","message":"no entry is prepared for this agent"}`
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

// prepareIssuance builds the ISSUANCE entry the stub prepares for its
// agent at the registration, signed by its entity key, the way a registry
// does.
func (s *stubRegistrar) prepareIssuance(t *testing.T) ([]byte, error) {
	t.Helper()
	raw, err := json.Marshal(s.got.PublicKey)
	if err != nil {
		return nil, err
	}
	operational, err := jwk.ParseKey(raw)
	if err != nil {
		return nil, err
	}
	lr := s.preparedLogRef()
	domain := cmp.Or(s.prepareFor, stubFQDN)
	at := s.entryAt
	if at.IsZero() {
		at = stubCreatedAt
	}
	return issuanceEntry(t, lr, domain, stubEntity, at, operational, keyProvider(t, "ed25519-a-private"), nil)
}

// preparedLogRef is the stream the stub's entries name.
func (s *stubRegistrar) preparedLogRef() string {
	if s.otherLogRef {
		return "c2sp-tlog:public:https://other.test/log#" + stubStream
	}
	return logRef
}

// stubCreatedAt is the created_at the stub's status answers.
var stubCreatedAt = time.Date(2026, 10, 14, 12, 0, 0, 0, time.UTC)

// issuanceEntry builds an ISSUANCE entry for domain in the stream lr
// under the entity key, timestamped at, signed by it, and countersigned by
// operational when a provider is given: the bytes a registry prepares, or
// the entry as it sits in the log. The ku it carries is the operational
// key given.
func issuanceEntry(t *testing.T, lr, domain, governance string, at time.Time, operational jwk.Key, entity, countersigner dnsid.KeyProvider) ([]byte, error) {
	t.Helper()
	client, err := c2sptlog.New(lr)
	if err != nil {
		return nil, err
	}
	prepared, err := client.PrepareEvent(dnsidlog.LogEvent{
		Type:                        dnsidlog.LogEventIssuance,
		Domain:                      domain,
		Timestamp:                   at,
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

// withHead adds the ISSUANCE as chain_head to an ACTIVE agent, as a
// registry reports it once the entry is in the log.
func (s *stubRegistrar) withHead(a answer) answer {
	if s.issuance == nil || s.issuance.entry == nil || !strings.Contains(a.body, `"state":"ACTIVE"`) {
		return a
	}
	index := strconv.FormatUint(s.issuance.index, 10)
	a.body = `{"chain_head":{"type":"ISSUANCE","seq":0,"index":` + index + `,"entry_hash":"` + dnsidcrypto.EntryHash(s.issuance.entry) + `","event_ref":"` + s.preparedLogRef() + `@` + index + `"},` + strings.TrimPrefix(a.body, "{")
	return a
}

// registerIssuance mounts the log write routes on the API mux: prepare
// answers the entry the registration prepared, and events checks a
// submission against the preparation as a registry does, appends it to
// the stub's log, flips the agent to active and answers 202 queued,
// then 200 logged to the same bytes. The fields pick the failing shapes.
func (s *stubRegistrar) registerIssuance(t *testing.T, api *http.ServeMux, write func(http.ResponseWriter, answer)) {
	t.Helper()
	lr := s.preparedLogRef()
	api.HandleFunc("GET /v2/agent/{fqdn}/prepare/issuance", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.PathValue("fqdn") != stubFQDN:
			write(w, s.unknown)
		case s.prepare.status != 0:
			write(w, s.prepare)
		case s.issuance == nil:
			write(w, answer{http.StatusNotFound, preparationNotFound})
		default:
			write(w, answer{http.StatusOK, string(s.issuance.prepared)})
		}
	})
	api.HandleFunc("POST /v2/agent/{fqdn}/events", func(w http.ResponseWriter, r *http.Request) {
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
		result := func(status int, index uint64) {
			write(w, answer{status, `{"state":"logged","entry_hash":"` + dnsidcrypto.EntryHash(entry) + `","index":` + strconv.FormatUint(index, 10) + `,"event_ref":"` + lr + `@` + strconv.FormatUint(index, 10) + `"}`})
		}
		queued := func() {
			write(w, answer{http.StatusAccepted, `{"state":"queued","entry_hash":"` + dnsidcrypto.EntryHash(entry) + `"}`})
		}
		if s.issuance == nil {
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
		if _, err := client.PreparedEntryBytes(r.Context(), submitted); err != nil && !s.acceptTampered {
			write(w, answer{http.StatusUnprocessableEntity, signatureInvalid})
			return
		}
		s.issuance.entry, s.issuance.index, s.activated = entry, uint64(len(s.tlog.entries)), true
		s.tlog.entries = append(s.tlog.entries, entry)
		queued()
	})
}
