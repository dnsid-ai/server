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

package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	formatlog "github.com/transparency-dev/formats/log"
	formatnote "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"

	dnsidcrypto "github.com/dnsid-ai/server/crypto"
)

// The stub's zone, the name it registers every agent under, the stream
// its record names and that stream's log reference.
const (
	zone   = "agents.test"
	fqdn   = "a." + zone
	stream = "c3R1Yi1zdHJlYW0"
	logRef = "c2sp-tlog:public:https://" + zone + "/tlog#" + stream
)

// strictDecode decodes JSON into v, refusing a member v does not name as
// the contract's request bodies do.
func strictDecode(r io.Reader, v any) error {
	d := json.NewDecoder(r)
	d.DisallowUnknownFields()
	return d.Decode(v)
}

// refuseRegistration judges a registration body the way the registry
// does: 0 to create the agent and 400 for a body it cannot use, so the
// malformed-registration outline passes.
func refuseRegistration(raw []byte) int {
	var req struct {
		FQDN            string          `json:"fqdn"`
		DisplayName     string          `json:"display_name"`
		CapabilitiesURL string          `json:"capabilities_url"`
		PublicKey       json.RawMessage `json:"public_key"`
	}
	if strictDecode(bytes.NewReader(raw), &req) != nil {
		return http.StatusBadRequest
	}
	if name, err := dnsid.NormalizeFQDN(req.FQDN); err != nil || !strings.HasSuffix(name, "."+zone) {
		return http.StatusBadRequest
	}
	if u, err := url.Parse(req.CapabilitiesURL); req.CapabilitiesURL != "" && (err != nil || u.Scheme != "https" || u.Fragment != "") {
		return http.StatusBadRequest
	}
	key, err := jwk.ParseKey(req.PublicKey)
	if err != nil {
		return http.StatusBadRequest
	}
	use, _ := key.KeyUsage()
	if use != "" && use != string(jwk.ForSignature) {
		return http.StatusBadRequest
	}
	if _, err := dnsidcrypto.KeyAlgorithm(key); err != nil {
		return http.StatusBadRequest
	}
	return 0
}

// completeJWK returns the members of a public JWK with its RFC 7638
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

// entityKey is the entity key the stub serves, a public Ed25519 JWK that
// is not the one the runner registers: the RFC 8037 key under its
// thumbprint as kid, whose private half keyProvider loads from the
// runner's copy of the test keys.
const (
	entityKid = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
	entityKey = `{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","kid":"` + entityKid + `","alg":"EdDSA"}`
)

// keyProvider loads a private key fixture of the runner's copy as the
// dnsid.KeyProvider that signs with it.
func keyProvider(t *testing.T, name string) *dnsid.LocalKeyProvider {
	t.Helper()
	kp, err := dnsid.NewLocalKeyProvider(filepath.Join("..", "..", "conformance", "testdata", "keys", name+".json"))
	require.NoError(t, err)
	return kp
}

func entityPrivate(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "conformance", "testdata", "keys", "rfc8037-private.json"))
	require.NoError(t, err)
	var key struct {
		D string `json:"d"`
	}
	require.NoError(t, json.Unmarshal(raw, &key))
	seed, err := base64.RawURLEncoding.DecodeString(key.D)
	require.NoError(t, err)
	return ed25519.NewKeyFromSeed(seed)
}

// stubRecord is the stub's _dnsid record for its one agent, unsigned,
// and stubTXT the same signed by the entity key as a TXT value.
func stubRecord() *dnsid.TXTRecord {
	return &dnsid.TXTRecord{
		Version:      dnsid.DefaultPublishProfile,
		GovernanceID: zone,
		EntityKeyURI: "https://" + zone + "/.well-known/dnsid/entity.jwks",
		KeyURI:       "https://" + fqdn + "/.well-known/jwks.json",
		StatusURI:    "https://" + zone + "/.well-known/dnsid/status/" + fqdn,
		LogRef:       logRef,
	}
}

func stubTXT(t *testing.T, ref string) string {
	t.Helper()
	rec := stubRecord()
	rec.LogRef = ref
	sig := ed25519.Sign(entityPrivate(t), rec.CanonicalContent())
	value, err := rec.WithSignature(base64.RawURLEncoding.EncodeToString(sig)).MarshalTXT()
	require.NoError(t, err)
	return value
}

// stub is a registry that passes the core, lifecycle and tlog-write
// suites: health, version, one agent at a fixed name in PROVISIONING
// with its records published, whose registered key it serves as a JWKS
// with a kid and an alg on every spelling of its name, the entity key
// and the status document on the zone, refusal of the malformed
// registrations, a list of that agent and one other paged by a token
// that names the last agent of a page, the ISSUANCE entry it prepares
// and takes back countersigned, which flips the agent to
// ACTIVE and goes into its log, and the revoke, cancel and retire of
// that agent, with a REVOCATION or RETIREMENT entry after an ISSUANCE.
// Every other host reaches the API. With healthy false the health route
// answers 503. It returns the URL and a getter for the signed TXT value.
func stub(t *testing.T, healthy bool) (string, func() string) {
	t.Helper()
	// The registered key, as sent; the ed25519-a fixture until an agent
	// registers, for a run that names the agent instead, whose private
	// half countersigned the ISSUANCE entry the log holds from the start.
	var key map[string]any
	raw, err := os.ReadFile(filepath.Join("..", "..", "conformance", "testdata", "keys", "ed25519-a.json"))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &key))
	// served is the registered key as the JWKS serves it, completed with
	// its thumbprint as kid and its algorithm as alg when it carries none.
	served := func() map[string]any {
		out, err := completeJWK(key)
		require.NoError(t, err)
		return out
	}
	refuse := func(w http.ResponseWriter, status int, code string) {
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, `{"error":%q,"message":"stub"}`, code)
	}
	entity := keyProvider(t, "rfc8037-private")
	entityPublic, err := jwk.ParseKey([]byte(entityKey))
	require.NoError(t, err)
	// createdAt is the last registration's time, which its entry carries,
	// and ref its stream's log reference: the record's, until the agent's
	// name is registered again by name, which takes a fresh stream.
	createdAt := time.Now().UTC().Truncate(time.Second)
	ref := logRef
	var txt atomic.Value
	txt.Store(stubTXT(t, ref))
	// held is whether a registration naming the stub's one name finds it
	// taken while the agent is live. A refused registration clears it, so
	// the apex scenario, which names it after the entity scenario's
	// refusal, registers.
	held := false
	// issue builds the stub's ISSUANCE entry for the served key, signed by
	// the entity key, and countersigned by the given provider when one is
	// given.
	issue := func(countersigner dnsid.KeyProvider) ([]byte, error) {
		rawKey, err := json.Marshal(served())
		if err != nil {
			return nil, err
		}
		operational, err := jwk.ParseKey(rawKey)
		if err != nil {
			return nil, err
		}
		client, err := c2sptlog.New(ref)
		if err != nil {
			return nil, err
		}
		prepared, err := client.PrepareEvent(dnsidlog.LogEvent{
			Type: dnsidlog.LogEventIssuance, Domain: fqdn, Timestamp: createdAt, GovernanceID: zone,
			InitialOperationalPublicKey: operational, InitialEntityPublicKey: entityPublic,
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
	log := &stubLog{}
	issued, err := issue(keyProvider(t, "ed25519-a-private"))
	require.NoError(t, err)
	log.append(issued)
	// The one agent's preparation and whether it was accepted; a
	// registration is a new agent, so both start over and the log with
	// them.
	var (
		activated bool
		prepared  []byte
		accepted  []byte
		index     uint64
		// revoked is the specification's reason once the agent is
		// revoked, retired whether it retired, cancelled whether a
		// cancel deleted it, and lifecycle the revoke's, cancel's or
		// retire's answer.
		revoked   string
		retired   bool
		cancelled bool
		lifecycle []byte
		// rotated is the last KEY_ROTATION the stub took, at rotatedAt
		// with rotatedSeq.
		rotated               []byte
		rotatedAt, rotatedSeq uint64
		// registration is the last 201's request, its random name and
		// its answer, which the same request before a submit gets again.
		registration, registeredAs, registered []byte
	)
	// closing is the stub's REVOCATION or RETIREMENT entry for the
	// accepted ISSUANCE: chained to it and signed by the entity key alone.
	// afterHead is the stream's client and the chain of the entry after
	// the head: the last KEY_ROTATION, or the accepted ISSUANCE.
	afterHead := func() (*c2sptlog.Client, c2sptlog.Chain, error) {
		client, err := c2sptlog.New(ref)
		if err != nil {
			return nil, c2sptlog.Chain{}, err
		}
		issued, err := client.ParsePreparedEvent(accepted)
		if err != nil {
			return nil, c2sptlog.Chain{}, err
		}
		event, err := issued.Event()
		if err != nil {
			return nil, c2sptlog.Chain{}, err
		}
		if rotated == nil {
			hash := dnsidcrypto.StateHash(fqdn, "ACTIVE", event.InitialEntityThumbprint, event.InitialOperationalThumbprint)
			return client, c2sptlog.Chain{Sequence: 1, PreviousEventID: c2sptlog.EventID(issued.SignedBytes()), PreviousStateHash: hash}, nil
		}
		last, err := client.ParsePreparedEvent(rotated)
		if err != nil {
			return nil, c2sptlog.Chain{}, err
		}
		next, err := last.Event()
		if err != nil {
			return nil, c2sptlog.Chain{}, err
		}
		hash := dnsidcrypto.StateHash(fqdn, "ACTIVE", event.InitialEntityThumbprint, next.NewOperationalThumbprint)
		return client, c2sptlog.Chain{Sequence: rotatedSeq + 1, PreviousEventID: c2sptlog.EventID(last.SignedBytes()), PreviousStateHash: hash}, nil
	}
	closing := func(typ dnsidlog.LogEventType, reason string) ([]byte, error) {
		client, chain, err := afterHead()
		if err != nil {
			return nil, err
		}
		end := dnsidlog.LogEvent{Type: typ, Domain: fqdn, Timestamp: time.Now().UTC().Truncate(time.Second), Reason: reason}
		unsigned, err := client.PrepareEventWithChain(end, chain)
		if err != nil {
			return nil, err
		}
		sig, err := entity.Sign(unsigned.SignedBytes())
		if err != nil {
			return nil, err
		}
		end.InitialEntityKid, end.InitialEntitySignature = sig.Kid, base64.RawURLEncoding.EncodeToString(sig.Signature)
		signed, err := client.PrepareEventWithChain(end, chain)
		if err != nil {
			return nil, err
		}
		return signed.Bytes()
	}
	// agent is the status route's answer for the one agent as it stands.
	agent := func() map[string]any {
		rec := stubRecord()
		state, transition := "PROVISIONING", "2026-10-14T12:00:00Z"
		if activated {
			state, transition = "ACTIVE", "2026-10-14T12:01:00Z"
		}
		body := map[string]any{"fqdn": fqdn, "fqdn_display": fqdn, "zone": zone, "stream_id": ref[strings.LastIndex(ref, "#")+1:],
			"created_at": createdAt.Format(time.RFC3339), "dns": "none", "pending_entries": []any{},
			"record": map[string]any{"v": rec.Version, "ku": rec.KeyURI, "ek": rec.EntityKeyURI, "su": rec.StatusURI, "lr": ref, "gi": rec.GovernanceID}}
		if revoked != "" {
			state, transition = "REVOKED", "2026-10-14T12:02:00Z"
			body["revocation_reason"] = revoked
		}
		if retired {
			state, transition = "RETIRED", "2026-10-14T12:02:00Z"
		}
		body["state"], body["last_transition_at"] = state, transition
		if activated {
			body["dns"] = "published"
			if revoked != "" || retired {
				body["dns"] = "withdrawn"
			}
		}
		if entries := log.snapshot(); activated && len(entries) > 0 {
			head, index := "ISSUANCE", len(entries)-1
			switch {
			case retired:
				head = "RETIREMENT"
			case revoked != "":
				head = "REVOCATION"
			case rotated != nil:
				head = "KEY_ROTATION"
			}
			// The stub's log holds the one stream, so an entry's seq is its index.
			body["chain_head"] = map[string]any{"type": head, "seq": index, "index": index, "event_id": eventID(entries[index]),
				"entry_hash": dnsidcrypto.EntryHash(entries[index]), "event_ref": ref + "@" + strconv.Itoa(index)}
		}
		return body
	}
	// moved refuses a lifecycle request whose stream_id is not the
	// current stream's, reporting whether it did.
	moved := func(w http.ResponseWriter, r *http.Request) bool {
		named := r.URL.Query().Get("stream_id")
		if named == "" || strings.HasSuffix(ref, "#"+named) {
			return false
		}
		refuse(w, http.StatusConflict, "stream_moved")
		return true
	}
	// answerLifecycle keeps the agent as the lifecycle answer and sends it.
	answerLifecycle := func(w http.ResponseWriter) {
		lifecycle, _ = json.Marshal(agent())
		_, _ = w.Write(lifecycle)
	}
	// gone reports whether the request names no agent the stub holds:
	// another name, or the one a cancel deleted.
	gone := func(r *http.Request) bool {
		return r.PathValue("fqdn") != fqdn || cancelled
	}
	mux, docs := http.NewServeMux(), http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		if !healthy {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("GET /version", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"version":"test"}`))
	})
	mux.HandleFunc("GET /openapi.json", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"openapi":"3.0.3","info":{"version":"0.3.0"}}`))
	})
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write([]byte("# TYPE http_requests_total counter\nhttp_requests_total{method=\"GET\",route=\"/health\",status_code=\"200\"} 1\n"))
	})
	mux.HandleFunc("POST /v2/agent", func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		// assert and return, not require: the handler runs on the
		// server's goroutine, where FailNow is undefined.
		if !assert.NoError(t, err) {
			refuse(w, http.StatusBadRequest, "bad_request")
			return
		}
		if status := refuseRegistration(raw); status != 0 {
			held = false
			refuse(w, status, "bad_request")
			return
		}
		var req struct {
			FQDN      string         `json:"fqdn"`
			PublicKey map[string]any `json:"public_key"`
		}
		if !assert.NoError(t, json.Unmarshal(raw, &req)) {
			refuse(w, http.StatusBadRequest, "bad_request")
			return
		}
		if string(registeredAs) == req.FQDN {
			if !bytes.Equal(raw, registration) || accepted != nil {
				refuse(w, http.StatusConflict, "agent_exists")
				return
			}
			_, _ = w.Write(registered)
			return
		}
		// The stub answers every name as fqdn: a random name is a new agent,
		// and fqdn itself registers the name again.
		if name, _ := dnsid.NormalizeFQDN(req.FQDN); name == fqdn {
			if held && revoked == "" && !retired && !cancelled {
				refuse(w, http.StatusConflict, "agent_exists")
				return
			}
			next, err := c2sptlog.GenerateStreamID()
			if !assert.NoError(t, err) {
				refuse(w, http.StatusInternalServerError, "internal")
				return
			}
			ref = strings.TrimSuffix(logRef, stream) + next
			txt.Store(stubTXT(t, ref))
		}
		key, held = req.PublicKey, true
		activated, accepted, revoked, retired, cancelled, lifecycle, rotated = false, nil, "", false, false, nil, nil
		log.reset()
		createdAt = time.Now().UTC().Truncate(time.Second)
		if prepared, err = issue(nil); !assert.NoError(t, err) {
			refuse(w, http.StatusInternalServerError, "internal")
			return
		}
		body := agent()
		body["issuance_entry"] = base64.StdEncoding.EncodeToString(prepared)
		registration, registeredAs = raw, []byte(req.FQDN)
		registered, err = json.Marshal(body)
		if !assert.NoError(t, err) {
			refuse(w, http.StatusInternalServerError, "internal")
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write(registered)
	})
	// The list holds the agent and one other, filtered by state, sorted
	// by the query; its token is the sort, the
	// order and the last name, encoded.
	mux.HandleFunc("GET /v2/agent", func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		for name := range query {
			if !slices.Contains([]string{"limit", "next", "sort", "order", "fqdn", "state", "created_since", "created_before", "transitioned_since", "transitioned_before", "zone", "revocation_reason"}, name) {
				refuse(w, http.StatusBadRequest, "bad_request")
				return
			}
		}
		limit := 50
		if v := query.Get("limit"); v != "" {
			if n, err := strconv.Atoi(v); err != nil || n < 1 || n > 200 {
				refuse(w, http.StatusBadRequest, "bad_request")
				return
			} else {
				limit = n
			}
		}
		sort, order := cmp.Or(query.Get("sort"), "fqdn"), cmp.Or(query.Get("order"), "asc")
		_, hasNext := query["next"]
		from, hasFrom := query["fqdn"]
		if hasFrom && (sort != "fqdn" || hasNext) {
			refuse(w, http.StatusBadRequest, "bad_request")
			return
		}
		states := query["state"]
		if len(states) == 0 {
			states = []string{"PENDING", "PROVISIONING", "VERIFYING", "ACTIVE"}
		}
		items := []map[string]any{}
		for _, item := range []map[string]any{agent(), {"fqdn": "b." + zone, "fqdn_display": "b." + zone, "zone": zone, "stream_id": "b3RoZXI", "state": "PROVISIONING",
			"last_transition_at": "2026-10-14T12:00:00Z", "created_at": "2026-10-14T12:00:00Z", "record": map[string]any{}, "dns": "none", "pending_entries": []any{}}} {
			if slices.Contains(states, item["state"].(string)) && (item["fqdn"] != fqdn || !cancelled) {
				items = append(items, item)
			}
		}
		key := func(item map[string]any) string {
			if sort == "fqdn" {
				return item["fqdn"].(string)
			}
			return item[sort].(string) + " " + item["fqdn"].(string)
		}
		slices.SortFunc(items, func(a, b map[string]any) int { return strings.Compare(key(a), key(b)) })
		if order == "desc" {
			slices.Reverse(items)
		}
		after := func(a, b string) bool { return (order == "asc") == (a > b) && a != b }
		if hasNext {
			raw, err := base64.RawURLEncoding.DecodeString(query.Get("next"))
			last, ok := strings.CutPrefix(string(raw), sort+"|"+order+"|")
			if err != nil || !ok {
				refuse(w, http.StatusBadRequest, "invalid_cursor")
				return
			}
			items = slices.DeleteFunc(items, func(item map[string]any) bool { return !after(key(item), last) })
		}
		if hasFrom {
			items = slices.DeleteFunc(items, func(item map[string]any) bool {
				return item["fqdn"] != from[0] && !after(item["fqdn"].(string), from[0])
			})
		}
		page := map[string]any{}
		if len(items) > limit {
			page["next_token"] = base64.RawURLEncoding.EncodeToString([]byte(sort + "|" + order + "|" + key(items[limit-1])))
			items = items[:limit]
		}
		page["agents"] = items
		_ = json.NewEncoder(w).Encode(page)
	})
	mux.HandleFunc("GET /v2/agent/{fqdn}/status", func(w http.ResponseWriter, r *http.Request) {
		if gone(r) {
			refuse(w, http.StatusNotFound, "not_found")
			return
		}
		_ = json.NewEncoder(w).Encode(agent())
	})
	mux.HandleFunc("GET /v2/agent/{fqdn}/prepare/issuance", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case gone(r):
			refuse(w, http.StatusNotFound, "not_found")
		case prepared == nil:
			refuse(w, http.StatusNotFound, "preparation_not_found")
		case activated:
			refuse(w, http.StatusConflict, "wrong_state")
		default:
			_, _ = w.Write(prepared)
		}
	})
	mux.HandleFunc("POST /v2/agent/{fqdn}/events", func(w http.ResponseWriter, r *http.Request) {
		if gone(r) {
			refuse(w, http.StatusNotFound, "not_found")
			return
		}
		entry, err := io.ReadAll(r.Body)
		if !assert.NoError(t, err) {
			refuse(w, http.StatusBadRequest, "bad_request")
			return
		}
		var named struct {
			LR string `json:"lr"`
		}
		if json.Unmarshal(entry, &named) == nil && named.LR != "" && named.LR != ref {
			refuse(w, http.StatusConflict, "stream_moved")
			return
		}
		if prepared == nil {
			refuse(w, http.StatusNotFound, "preparation_not_found")
			return
		}
		// result answers logged, naming the new key as key_id for a
		// KEY_ROTATION.
		result := func(status int, keyID string) {
			w.WriteHeader(status)
			named := ""
			if keyID != "" {
				named = fmt.Sprintf(`,"key_id":%q`, keyID)
			}
			_, _ = fmt.Fprintf(w, `{"state":"logged","entry_hash":%q,"index":%d,"event_ref":%q%s}`, dnsidcrypto.EntryHash(entry), index, ref+"@"+strconv.FormatUint(index, 10), named)
		}
		var typed struct {
			Type dnsidlog.LogEventType `json:"type"`
		}
		if json.Unmarshal(entry, &typed) == nil && typed.Type == dnsidlog.LogEventKeyRotation {
			if rotated != nil && bytes.Equal(entry, rotated) {
				if revoked != "" || retired {
					refuse(w, http.StatusConflict, "wrong_state")
					return
				}
				index = rotatedAt
				kid, _ := served()["kid"].(string)
				result(http.StatusOK, kid)
				return
			}
			status, code, next := checkRotation(ref, entry, createdAt, served())
			switch {
			case status != 0:
				refuse(w, status, code)
			case !activated || revoked != "" || retired:
				refuse(w, http.StatusConflict, "wrong_state")
			default:
				var chained struct {
					Seq uint64 `json:"seq"`
				}
				_ = json.Unmarshal(entry, &chained) // checkRotation parsed it
				key, rotated, rotatedAt, rotatedSeq = next, entry, log.append(entry), chained.Seq
				w.WriteHeader(http.StatusAccepted)
				_, _ = fmt.Fprintf(w, `{"state":"queued","entry_hash":%q}`, dnsidcrypto.EntryHash(entry))
			}
			return
		}
		if accepted != nil {
			if bytes.Equal(entry, accepted) {
				result(http.StatusOK, "")
				return
			}
			refuse(w, http.StatusUnprocessableEntity, "preparation_mismatch")
			return
		}
		client, err := c2sptlog.New(ref)
		if !assert.NoError(t, err) {
			refuse(w, http.StatusInternalServerError, "internal")
			return
		}
		submitted, err := client.ParsePreparedEvent(entry)
		if err != nil {
			refuse(w, http.StatusUnprocessableEntity, "invalid_entry")
			return
		}
		if _, err := client.PreparedEntryBytes(r.Context(), submitted); err != nil {
			refuse(w, http.StatusUnprocessableEntity, "signature_invalid")
			return
		}
		accepted, index, activated = entry, log.append(entry), true
		w.WriteHeader(http.StatusAccepted)
		_, _ = fmt.Fprintf(w, `{"state":"queued","entry_hash":%q}`, dnsidcrypto.EntryHash(entry))
	})
	mux.HandleFunc("POST /v2/agent/{fqdn}/prepare/key-rotation", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Previous string          `json:"previous_key_id"`
			Key      json.RawMessage `json:"public_key"`
		}
		if strictDecode(r.Body, &req) != nil {
			refuse(w, http.StatusBadRequest, "bad_request")
			return
		}
		previous := req.Previous
		current, _ := served()["kid"].(string)
		next, err := jwk.ParseKey(req.Key)
		var thumb string
		var usable bool
		if err == nil {
			thumb, _ = dnsidcrypto.Thumbprint(next)
			_, algErr := dnsidcrypto.KeyAlgorithm(next)
			usable = algErr == nil
		}
		switch {
		case gone(r):
			refuse(w, http.StatusNotFound, "not_found")
		case !activated || revoked != "" || retired, previous != current:
			refuse(w, http.StatusConflict, "wrong_state")
		case !usable || thumb == "" || thumb == current:
			refuse(w, http.StatusBadRequest, "invalid_public_key")
		default:
			client, chain, err := afterHead()
			if !assert.NoError(t, err) {
				refuse(w, http.StatusInternalServerError, "internal")
				return
			}
			prepared, err := client.PrepareEventWithChain(dnsidlog.LogEvent{
				Type: dnsidlog.LogEventKeyRotation, Domain: fqdn, Timestamp: time.Now().UTC().Truncate(time.Second),
				PreviousOperationalThumbprint: current, NewOperationalThumbprint: thumb, NewOperationalPublicKey: next,
			}, chain)
			if err != nil {
				refuse(w, http.StatusBadRequest, "invalid_public_key")
				return
			}
			entry, err := prepared.Bytes()
			if !assert.NoError(t, err) {
				refuse(w, http.StatusInternalServerError, "internal")
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			_, _ = w.Write(entry)
		}
	})
	mux.HandleFunc("POST /v2/agent/{fqdn}/revoke", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Reason string `json:"reason"`
		}
		strict := strictDecode(r.Body, &req)
		reason, ok := req.Reason, map[string]bool{"keyCompromise": true, "policyViolation": true, "superseded": true, "cessationOfOperation": true}[req.Reason]
		switch {
		case gone(r):
			refuse(w, http.StatusNotFound, "not_found")
		case moved(w, r):
		case !ok, strict != nil:
			refuse(w, http.StatusBadRequest, "bad_request")
		case retired, !activated:
			refuse(w, http.StatusConflict, "wrong_state")
		case revoked == reason:
			_, _ = w.Write(lifecycle)
		case revoked != "":
			refuse(w, http.StatusConflict, "wrong_state")
		default:
			entry, err := closing(dnsidlog.LogEventRevocation, reason)
			if !assert.NoError(t, err) {
				refuse(w, http.StatusInternalServerError, "internal")
				return
			}
			log.append(entry)
			revoked = reason
			answerLifecycle(w)
		}
	})
	mux.HandleFunc("POST /v2/agent/{fqdn}/cancel", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case gone(r):
			refuse(w, http.StatusNotFound, "not_found")
		case moved(w, r):
		case activated:
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"error":"wrong_state","message":"issuance in progress"}`))
		default:
			answerLifecycle(w)
			cancelled = true
		}
	})
	mux.HandleFunc("POST /v2/agent/{fqdn}/retire", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case gone(r):
			refuse(w, http.StatusNotFound, "not_found")
		case moved(w, r):
		case retired:
			_, _ = w.Write(lifecycle)
		case !activated || revoked != "":
			refuse(w, http.StatusConflict, "wrong_state")
		default:
			entry, err := closing(dnsidlog.LogEventRetirement, "")
			if !assert.NoError(t, err) {
				refuse(w, http.StatusInternalServerError, "internal")
				return
			}
			log.append(entry)
			retired = true
			answerLifecycle(w)
		}
	})
	log.mount(t, mux)
	mux.HandleFunc("GET /.well-known/dnsid/entity.jwks", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"keys":[` + entityKey + `]}`))
	})
	mux.HandleFunc("GET /.well-known/dnsid/status/{fqdn}", func(w http.ResponseWriter, r *http.Request) {
		if gone(r) {
			refuse(w, http.StatusNotFound, "not_found")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=300")
		if revoked != "" {
			_, _ = fmt.Fprintf(w, `{"state":"REVOKED","lastTransitionAt":"2026-10-14T12:02:00Z","revocationReason":%q}`, revoked)
			return
		}
		if retired {
			_, _ = w.Write([]byte(`{"state":"RETIRED","lastTransitionAt":"2026-10-14T12:02:00Z"}`))
			return
		}
		if activated {
			_, _ = w.Write([]byte(`{"state":"ACTIVE","lastTransitionAt":"2026-10-14T12:01:00Z"}`))
			return
		}
		_, _ = w.Write([]byte(`{"state":"PROVISIONING","lastTransitionAt":"2026-10-14T12:00:00Z"}`))
	})
	docs.HandleFunc("GET /.well-known/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if revoked != "" {
			w.WriteHeader(http.StatusGone)
			_, _ = fmt.Fprintf(w, `{"status":"revoked","reason":%q}`, revoked)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{served()}})
	})
	byHost := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if agentHost(r.Host) == fqdn {
			docs.ServeHTTP(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	})
	srv := httptest.NewServer(byHost)
	t.Cleanup(srv.Close)
	return srv.URL, func() string { return txt.Load().(string) }
}

// eventID is a logged entry's logical event ID, empty when it does not
// parse.
func eventID(entry []byte) string {
	var named struct {
		LR string `json:"lr"`
	}
	if json.Unmarshal(entry, &named) != nil {
		return ""
	}
	client, err := c2sptlog.New(named.LR)
	if err != nil {
		return ""
	}
	prepared, err := client.ParsePreparedEvent(entry)
	if err != nil {
		return ""
	}
	return c2sptlog.EventID(prepared.SignedBytes())
}

// checkRotation is the stub's check of a submitted KEY_ROTATION for the
// stream ref, whose ISSUANCE is timestamped issued and whose current key
// is current: a refusal's status and code, or 0 and the new key as sent.
func checkRotation(ref string, entry []byte, issued time.Time, current map[string]any) (int, string, map[string]any) {
	client, err := c2sptlog.New(ref)
	if err != nil {
		return http.StatusInternalServerError, "internal", nil
	}
	submitted, err := client.ParsePreparedEvent(entry)
	if err != nil {
		return http.StatusUnprocessableEntity, "invalid_entry", nil
	}
	event, err := submitted.Event()
	if err != nil || event.NewOperationalPublicKey == nil {
		return http.StatusUnprocessableEntity, "invalid_entry", nil
	}
	if canonical, err := submitted.Bytes(); err != nil || !bytes.Equal(canonical, entry) {
		return http.StatusUnprocessableEntity, "invalid_entry", nil
	}
	if event.Timestamp.Before(issued) || event.Timestamp.After(time.Now()) {
		return http.StatusUnprocessableEntity, "invalid_entry", nil
	}
	if kid, _ := current["kid"].(string); event.PreviousOperationalThumbprint != kid {
		return http.StatusConflict, "wrong_state", nil
	}
	raw, err := json.Marshal(event.NewOperationalPublicKey)
	if err != nil {
		return http.StatusUnprocessableEntity, "invalid_entry", nil
	}
	var next map[string]any
	if json.Unmarshal(raw, &next) != nil {
		return http.StatusUnprocessableEntity, "invalid_entry", nil
	}
	served, err := json.Marshal(current)
	if err != nil {
		return http.StatusInternalServerError, "internal", nil
	}
	previous, err := jwk.ParseKey(served)
	if err != nil {
		return http.StatusInternalServerError, "internal", nil
	}
	keys := map[c2sptlog.SignerRole]jwk.Key{c2sptlog.SignerPreviousOperational: previous, c2sptlog.SignerNewOperational: event.NewOperationalPublicKey}
	if dnsidcrypto.VerifySignatures(submitted, entry, keys) != nil {
		return http.StatusUnprocessableEntity, "signature_invalid", nil
	}
	return 0, "", next
}

// The tokens tokenStub accepts.
const (
	stubToken      = "stub-user-token"
	stubAdminToken = "stub-admin-token"
)

// tokenStub is stub behind the token authenticator's rule: a request under
// /v2 or to /metrics needs Bearer and stubToken or stubAdminToken, and
// gets 401 unauthorized with WWW-Authenticate: Bearer otherwise.
func tokenStub(t *testing.T) string {
	t.Helper()
	base, _ := stub(t, true)
	next, err := url.Parse(base)
	require.NoError(t, err)
	proxy := httputil.NewSingleHostReverseProxy(next)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		guarded := r.URL.Path == "/v2" || strings.HasPrefix(r.URL.Path, "/v2/") || r.URL.Path == "/metrics"
		if guarded && auth != "Bearer "+stubToken && auth != "Bearer "+stubAdminToken {
			w.Header().Set("WWW-Authenticate", "Bearer")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized","message":"stub"}`))
			return
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// stubLog is the stub's log: the entries it holds, fewer than a tile's
// worth, served under the prefix the stub's record names as a policy
// document naming a log key and one witness, both generated at mount, a
// checkpoint over the entries signed by the log key and cosigned by the
// witness at the time of the read, and the one level-zero tile and entry
// bundle the entries make. An empty log has no tiles.
type stubLog struct {
	mu      sync.Mutex
	entries [][]byte
}

// append adds entry and returns its index.
func (l *stubLog) append(entry []byte) uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries = append(l.entries, entry)
	return uint64(len(l.entries) - 1)
}

func (l *stubLog) reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries = nil
}

func (l *stubLog) snapshot() [][]byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([][]byte(nil), l.entries...)
}

// root is the RFC 6962 root of the entries: the hash of nothing for an
// empty tree, the leaf hash for one entry, and otherwise the node over
// the largest power-of-two prefix and the rest.
func root(entries [][]byte) []byte {
	switch n := len(entries); n {
	case 0:
		sum := sha256.Sum256(nil)
		return sum[:]
	case 1:
		h := tlog.RecordHash(entries[0])
		return h[:]
	default:
		k := 1
		for k*2 < n {
			k *= 2
		}
		var left, right tlog.Hash
		copy(left[:], root(entries[:k]))
		copy(right[:], root(entries[k:]))
		h := tlog.NodeHash(left, right)
		return h[:]
	}
}

// mount serves the log under /tlog/: every method but GET is 405, and
// a path that is not the policy document, the checkpoint or the one tile
// and entry bundle the entries make is 404.
func (l *stubLog) mount(t *testing.T, mux *http.ServeMux) {
	t.Helper()
	origin := zone + "/tlog"
	logKey, logVKey, err := note.GenerateKey(nil, origin)
	require.NoError(t, err)
	logSigner, err := note.NewSigner(logKey)
	require.NoError(t, err)
	witnessKey, witnessVKey, err := note.GenerateKey(nil, "witness."+origin)
	require.NoError(t, err)
	witness, err := formatnote.NewSignerForCosignatureV1(witnessKey)
	require.NoError(t, err)
	cosigVKey, err := formatnote.VKeyToCosignatureV1(witnessVKey)
	require.NoError(t, err)
	mux.HandleFunc("/tlog/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			w.WriteHeader(http.StatusMethodNotAllowed)
			_, _ = w.Write([]byte(`{"error":"method_not_allowed","message":"stub"}`))
			return
		}
		entries := l.snapshot()
		// The entries make one partial tile, 000.p/<n>, while there are
		// fewer than 256 of them, which a stub never reaches.
		tile := "000.p/" + strconv.Itoa(len(entries))
		switch r.URL.Path {
		case "/tlog/dnsid-policy":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = fmt.Fprintf(w, "log %s\nwitness self %s\nquorum self\n", logVKey, cosigVKey)
		case "/tlog/checkpoint":
			checkpoint := formatlog.Checkpoint{Origin: origin, Size: uint64(len(entries)), Hash: root(entries)}.Marshal()
			signed, err := note.Sign(&note.Note{Text: string(checkpoint)}, logSigner, witness)
			if !assert.NoError(t, err) {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = w.Write(signed)
		case "/tlog/tile/entries/" + tile:
			var out []byte
			for _, e := range entries {
				out = binary.BigEndian.AppendUint16(out, uint16(len(e)))
				out = append(out, e...)
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(out)
		case "/tlog/tile/0/" + tile:
			var out []byte
			for _, e := range entries {
				h := tlog.RecordHash(e)
				out = append(out, h[:]...)
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(out)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not_found","message":"stub"}`))
		}
	})
}

// stubNameserver serves the stub's current signed TXT and loopback A records,
// returning NXDOMAIN for other names. It returns its address as host:port.
func stubNameserver(t *testing.T, record func() string) string {
	t.Helper()
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		for _, q := range r.Question {
			header := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: dns.ClassINET, Ttl: 300}
			switch strings.ToLower(q.Name) {
			case "_dnsid." + fqdn + ".":
				if q.Qtype == dns.TypeTXT {
					txt := record()
					var strs []string
					for len(txt) > 255 {
						strs, txt = append(strs, txt[:255]), txt[255:]
					}
					strs = append(strs, txt)
					m.Answer = append(m.Answer, &dns.TXT{Hdr: header, Txt: strs})
				}
			case fqdn + ".":
				if q.Qtype == dns.TypeA {
					m.Answer = append(m.Answer, &dns.A{Hdr: header, A: net.IPv4(127, 0, 0, 1)})
				}
			default:
				m.Rcode = dns.RcodeNameError
			}
		}
		_ = w.WriteMsg(m)
	})
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	started := make(chan struct{})
	srv := &dns.Server{PacketConn: pc, Handler: handler, NotifyStartedFunc: func() { close(started) }}
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

// tlsFront serves base behind TLS, as Caddy fronts the server, and makes
// it the run's client for the test: a connection to port 443 of any host
// reaches the front, the Host header kept, and any other goes where it
// names. The front's certificate is httptest's, for example.com, so the
// client checks nothing; what the test checks is where a request goes.
func tlsFront(t *testing.T, base string) {
	t.Helper()
	target, err := url.Parse(base)
	require.NoError(t, err)
	front := httptest.NewTLSServer(httputil.NewSingleHostReverseProxy(target))
	t.Cleanup(front.Close)
	dialer := &net.Dialer{}
	httpClient = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if _, port, _ := net.SplitHostPort(addr); port == "443" {
				addr = front.Listener.Addr().String()
			}
			return dialer.DialContext(ctx, network, addr)
		},
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // see above
	}}
	t.Cleanup(func() { httpClient = nil })
}

func runArgs(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	// The stub holds zone, not the runner's default.
	code = run(append([]string{"--no-colors", "--zone", zone}, args...), &out, &errb)
	return code, out.String(), errb.String()
}

func TestExitCodes(t *testing.T) {
	healthy, _ := stub(t, true)
	broken, _ := stub(t, false)
	down := httptest.NewServer(http.NotFoundHandler())
	downURL := down.URL
	down.Close()

	cases := []struct {
		name string
		args []string
		code int
	}{
		{"pass", []string{"--base-url", healthy}, 0},
		{"pass one suite", []string{"--base-url", healthy, "core"}, 0},
		{"pass the lifecycle suite", []string{"--base-url", healthy, "lifecycle"}, 0},
		{"pass one scenario", []string{"--base-url", healthy, "--tags", "@health"}, 0},
		{"fail", []string{"--base-url", broken}, 1},
		{"unreachable", []string{"--base-url", downURL}, 1},
		{"no base url", []string{"core"}, exitUsage},
		{"base url without scheme", []string{"--base-url", "localhost:8080"}, exitUsage},
		{"base url with wrong scheme", []string{"--base-url", "ftp://localhost:8080"}, exitUsage},
		{"unknown suite", []string{"--base-url", healthy, "nope"}, exitUsage},
		{"suite without scenarios", []string{"--base-url", healthy, "oidc"}, exitUsage},
		{"spec without a resolver", []string{"--base-url", healthy, "spec"}, exitUsage},
		{"agent without a resolver", []string{"--base-url", healthy, "--agent-fqdn", fqdn}, exitUsage},
		{"agent that is not a name", []string{"--agent-fqdn", "not a name", "--resolver", "127.0.0.1:5353"}, exitUsage},
		{"resolver without an agent or a base url", []string{"--resolver", "127.0.0.1:5353"}, exitUsage},
		{"resolver without a port", []string{"--base-url", healthy, "--resolver", "127.0.0.1"}, exitUsage},
		{"core without a base url", []string{"--agent-fqdn", fqdn, "--resolver", "127.0.0.1:5353", "core"}, exitUsage},
		{"unknown flag", []string{"--base-url", healthy, "--bogus"}, exitUsage},
		{"definitions need no base url", []string{"--definitions"}, 0},
		{"version", []string{"--version"}, 0},
		{"help", []string{"--help"}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, _, stderr := runArgs(t, tc.args...)
			assert.Equalf(t, tc.code, code, "exit code; stderr: %s", stderr)
		})
	}
}

// TestExploreFlags checks the explore subcommand refuses flags it cannot
// use before it opens the terminal.
func TestExploreFlags(t *testing.T) {
	cases := map[string]struct {
		args []string
		code int
	}{
		"help":                             {[]string{"--help"}, 0},
		"no base url":                      {nil, exitUsage},
		"resolver without a log reference": {[]string{"--resolver", "127.0.0.1:5353"}, exitUsage},
		"resolver without a port":          {[]string{"--base-url", "http://localhost:8080", "--resolver", "127.0.0.1"}, exitUsage},
		"base url with wrong scheme":       {[]string{"--base-url", "ftp://localhost:8080"}, exitUsage},
		"unknown flag":                     {[]string{"--base-url", "http://localhost:8080", "--bogus"}, exitUsage},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var out, errb bytes.Buffer
			code := run(append([]string{"explore"}, tc.args...), &out, &errb)
			assert.Equalf(t, tc.code, code, "exit code; stderr: %s", errb.String())
		})
	}
}

func TestReport(t *testing.T) {
	url, _ := stub(t, true)

	t.Run("dnsid-pretty by default", func(t *testing.T) {
		code, stdout, _ := runArgs(t, "--base-url", url, "--apex-zone", fqdn)
		require.Equal(t, 0, code)
		assert.NotContains(t, stdout, "\x1b[")
		assert.Contains(t, stdout, "core\n  agent-jwks\n    jwks                                                    PASS\n    jwks-kid                                                PASS\n    jwks-host: with a port                                  PASS\n")
		assert.Contains(t, stdout, "    jwks-host: the zone apex                                PASS\n  agent-list\n    list-agents                                             PASS\n    list-agents-page                                        PASS\n    list-agents-sorted                                      PASS\n    list-agents-bad-next                                    PASS\n    list-agents-next-other-query                            PASS\n    list-agents-fqdn-time-sort                              PASS\n    list-agents-from-then-next                              PASS\n    list-agents-unknown-parameter                           PASS\n    list-agents-bad-limit                                   PASS\n  agent-register\n    register                                                PASS\n")
		assert.Contains(t, stdout, "    register-malformed: a private key                       PASS\n")
		assert.Contains(t, stdout, "  server-health\n    health                                                  PASS\n    version                                                 PASS\n    contract                                                PASS\n    metrics                                                 PASS\n  status-service\n    status-service                                          PASS\n    status-service-unknown                                  PASS\n    status-service-active                                   PASS\n")
		assert.Contains(t, stdout, "\ntlog-write\n  tlog-issuance\n    tlog-issuance                                           PASS\n    tlog-issuance-acknowledged                              PASS\n    tlog-issuance-prepare                                   PASS\n    tlog-issuance-prepare-logged                            PASS\n    tlog-issuance-replay                                    PASS\n    tlog-issuance-tampered                                  PASS\n    tlog-issuance-stream-moved                              PASS\n    tlog-issuance-not-an-entry                              PASS\n    tlog-issuance-not-prepared                              PASS\n")
		assert.Contains(t, stdout, "\n118 passed, 0 failed, 7 skipped\n")
	})

	t.Run("the apex scenario is skipped without --apex-zone", func(t *testing.T) {
		code, stdout, _ := runArgs(t, "--base-url", url)
		require.Equal(t, 0, code)
		assert.Contains(t, stdout, "117 passed, 0 failed, 8 skipped")
	})

	t.Run("colour unless --no-colors", func(t *testing.T) {
		var out, errb bytes.Buffer
		code := run([]string{"--base-url", url, "--tags", "@health"}, &out, &errb)
		require.Equal(t, 0, code)
		assert.Contains(t, out.String(), "\x1b[32mPASS")
	})

	t.Run("a failure names the step and the fault", func(t *testing.T) {
		base, _ := stub(t, false)
		code, stdout, _ := runArgs(t, "--base-url", base, "--tags", "@health")
		require.Equal(t, 1, code)
		assert.Contains(t, stdout, "health  FAIL  the registry answers 200 with: GET /health returned HTTP 503")
		assert.Contains(t, stdout, "\n0 passed, 1 failed, 0 skipped\n")
	})

	t.Run("godog's pretty lists the steps", func(t *testing.T) {
		code, stdout, _ := runArgs(t, "--base-url", url, "--format", "pretty", "--tags", "@health")
		require.Equal(t, 0, code)
		assert.Contains(t, stdout, "When the runner reads /health")
		assert.Contains(t, stdout, "1 scenarios (1 passed)")
	})

	t.Run("cucumber json", func(t *testing.T) {
		code, stdout, _ := runArgs(t, "--base-url", url, "--apex-zone", fqdn, "--format", "cucumber")
		require.Equal(t, 0, code)
		var features []struct {
			Name     string `json:"name"`
			Elements []struct {
				Name string `json:"name"`
			} `json:"elements"`
		}
		require.NoErrorf(t, json.Unmarshal([]byte(stdout), &features), "stdout:\n%s", stdout)
		require.Len(t, features, 15)
		assert.Equal(t, "agent-jwks", features[0].Name)
		assert.Len(t, features[0].Elements, 7, "two scenarios and the five rows of the host outline")
		assert.Equal(t, "agent-list", features[1].Name)
		assert.Len(t, features[1].Elements, 9, "the lookup, the page, the order, the walk from a name and five refusals")
		assert.Equal(t, "agent-register", features[2].Name)
		assert.Len(t, features[2].Elements, 30, "eleven scenarios and the nineteen rows of the malformed outline")
		assert.Equal(t, "agent-retirement", features[3].Name)
		assert.Len(t, features[3].Elements, 9, "five retire scenarios, three refusals and the name registered again")
		assert.Equal(t, "agent-revoke", features[4].Name)
		assert.Len(t, features[4].Elements, 16, "eleven revoke and five cancel scenarios")
		assert.Equal(t, "auth-token", features[5].Name)
		assert.Len(t, features[5].Elements, 5, "the five token scenarios, skipped without --token")
		assert.Equal(t, "identity-record", features[6].Name)
		assert.Len(t, features[6].Elements, 1, "the entity key scenario")
		assert.Equal(t, "key-algorithms", features[7].Name)
		assert.Len(t, features[7].Elements, 1)
		assert.Equal(t, "key-rotation", features[8].Name)
		assert.Len(t, features[8].Elements, 1)
		assert.Equal(t, "status-service", features[10].Name)
		assert.Len(t, features[10].Elements, 4)
		assert.Equal(t, "tlog-issuance", features[11].Name)
		assert.Len(t, features[11].Elements, 9)
		assert.Equal(t, "tlog-key-rotation", features[12].Name)
		assert.Len(t, features[12].Elements, 11, "the submit, the same bytes again and nine refusals")
		assert.Equal(t, "tlog-key-rotation-prepare", features[13].Name)
		assert.Len(t, features[13].Elements, 10, "the prepare, the read it is, six refusals and the two rows of the key outline")
		assert.Equal(t, "tlog-read-surface", features[14].Name)
		assert.Len(t, features[14].Elements, 8, "the four refused paths and the four read-only routes")
	})

	t.Run("dnsid-markdown beside dnsid-pretty", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "report.md")
		code, stdout, _ := runArgs(t, "--base-url", url, "--apex-zone", fqdn, "--format", "dnsid-pretty,dnsid-markdown:"+path)
		require.Equal(t, 0, code)
		assert.Contains(t, stdout, "118 passed, 0 failed, 7 skipped")
		md, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Contains(t, string(md), "125 scenarios: 118 passed, 0 failed, 7 skipped")
		assert.Contains(t, string(md), "| agent-register | registering a name with a key creates a managed agent | PASS | - | - |")
		assert.Contains(t, string(md), "| agent-register | a malformed registration is refused: a private key | PASS | - | - |")
	})

	t.Run("definitions list the sentences", func(t *testing.T) {
		code, stdout, _ := runArgs(t, "--definitions")
		require.Equal(t, 0, code)
		assert.Contains(t, stdout, "the registry answers (\\d+) with:")
	})

	t.Run("usage error is printed once", func(t *testing.T) {
		_, stdout, stderr := runArgs(t, "--bogus")
		assert.Equalf(t, 1, strings.Count(stderr, "bogus"), "stderr:\n%s", stderr)
		assert.Empty(t, stdout)
	})

	t.Run("usage errors name the flag", func(t *testing.T) {
		for _, tc := range []struct {
			args []string
			want string
		}{
			{[]string{"--base-url", url, "spec"}, `suite "spec" needs --resolver`},
			{[]string{"--base-url", url, "--agent-fqdn", fqdn}, "--agent-fqdn needs --resolver"},
			{[]string{"--resolver", "127.0.0.1:5353"}, "--resolver needs --agent-fqdn"},
			{[]string{"--agent-fqdn", fqdn, "--resolver", "127.0.0.1:5353", "core"}, `suite "core" needs --base-url`},
			{[]string{}, "--base-url is required, or --agent-fqdn with --resolver"},
		} {
			code, _, stderr := runArgs(t, tc.args...)
			assert.Equal(t, exitUsage, code)
			assert.Containsf(t, stderr, tc.want, "args %v", tc.args)
		}
	})
}

// TestTokenSuite runs every suite against the stub behind a token: the
// auth scenarios pass, and so does every other one, so each request to
// the API, dnsid-go's among them, carried the user token.
func TestTokenSuite(t *testing.T) {
	base := tokenStub(t)
	code, stdout, stderr := runArgs(t, "--base-url", base, "--apex-zone", fqdn, "--token", stubToken, "--admin-token", stubAdminToken)
	require.Equalf(t, 0, code, "stderr: %s\nstdout:\n%s", stderr, stdout)
	assert.Contains(t, stdout, "auth\n  auth-token\n    token-required                                          PASS\n    token-wrong                                             PASS\n    token-metrics                                           PASS\n    token-user                                              PASS\n    token-admin                                             PASS\n")
	assert.Contains(t, stdout, "\n123 passed, 0 failed, 2 skipped\n")

	code, stdout, _ = runArgs(t, "--base-url", base, "--token", stubToken, "auth")
	require.Equal(t, 0, code)
	assert.Contains(t, stdout, "\n4 passed, 0 failed, 1 skipped\n", "the admin scenario needs --admin-token")

	code, _, _ = runArgs(t, "--base-url", base, "--token", stubToken+"x", "--tags", "@list-agents")
	assert.Equal(t, 1, code, "another token is refused")
}

// TestSpecSuite checks how the spec suite joins a run: with a resolver it
// runs before the reference suites, against an agent the runner
// registers through the base URL when none is named, and against the
// named one, registering nothing, when one is.
func TestSpecSuite(t *testing.T) {
	specReport := "    reregister-retired                                      PASS\n  key-algorithms\n    key-algorithms                                          PASS\n  key-rotation\n    key-rotation                                            PASS\n\nspec\n  ek-entity-key\n    ek-entity-key                                           PASS\n  ku-operational-key\n    ku-operational-key                                      PASS\n  log-checkpoint\n    log-checkpoint                                          PASS\n  log-issuance-entry\n    log-issuance-entry                                      PASS\n  log-tiles\n    log-tiles                                               PASS\n  record-published\n    record-published                                        PASS\n  su-status\n    su-status                                               PASS\n\ntlog-write\n"

	t.Run("with a resolver the spec suite joins the run", func(t *testing.T) {
		base, record := stub(t, true)
		tlsFront(t, base)
		resolver := stubNameserver(t, record)
		code, stdout, stderr := runArgs(t, "--base-url", base, "--resolver", resolver)
		require.Equalf(t, 0, code, "stderr: %s\nstdout:\n%s", stderr, stdout)
		assert.Contains(t, stdout, specReport)
		assert.Contains(t, stdout, "\nscenarios that did not pass\n  token-required                                          SKIPPED\n  token-wrong                                             SKIPPED\n  token-metrics                                           SKIPPED\n  token-user                                              SKIPPED\n  token-admin                                             SKIPPED\n  apex                                                    SKIPPED\n\n126 passed, 0 failed, 6 skipped\n")
	})

	t.Run("without a resolver the spec suite is left out", func(t *testing.T) {
		base, _ := stub(t, true)
		code, stdout, _ := runArgs(t, "--base-url", base)
		require.Equal(t, 0, code)
		assert.NotContains(t, stdout, "spec\n")
		assert.Contains(t, stdout, "\n117 passed, 0 failed, 8 skipped\n")
	})

	t.Run("the hand-over registers one agent and activates it", func(t *testing.T) {
		var registrations, submissions int
		url, record := stubCounting(t, &registrations, &submissions)
		tlsFront(t, url)
		resolver := stubNameserver(t, record)
		code, stdout, _ := runArgs(t, "--base-url", url, "--resolver", resolver, "spec")
		require.Equalf(t, 0, code, "stdout:\n%s", stdout)
		assert.Contains(t, stdout, "\n7 passed, 0 failed, 0 skipped\n")
		assert.Equal(t, 1, registrations)
		assert.Equal(t, 1, submissions, "the hand-over submits the ISSUANCE entry once and reads its index from the status")
	})

	t.Run("a named agent registers nothing", func(t *testing.T) {
		var registrations, submissions int
		url, record := stubCounting(t, &registrations, &submissions)
		tlsFront(t, url)
		resolver := stubNameserver(t, record)
		code, stdout, _ := runArgs(t, "--base-url", url, "--resolver", resolver, "--agent-fqdn", strings.ToUpper(fqdn)+".", "spec")
		require.Equalf(t, 0, code, "stdout:\n%s", stdout)
		assert.Contains(t, stdout, "\n7 passed, 0 failed, 0 skipped\n")
		assert.Equal(t, 0, registrations)
		assert.Equal(t, 0, submissions, "a named agent is expected to be active already")
	})

	t.Run("a registration that fails fails every spec scenario", func(t *testing.T) {
		refusing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"unavailable","message":"later"}`))
		}))
		t.Cleanup(refusing.Close)
		resolver := stubNameserver(t, func() string { return "" })
		code, stdout, _ := runArgs(t, "--base-url", refusing.URL, "--resolver", resolver, "spec")
		require.Equal(t, 1, code)
		assert.Contains(t, stdout, "registering an agent for the spec suite: POST /v2/agent returned HTTP 503 unavailable: later, want 201")
		assert.Contains(t, stdout, "\n0 passed, 7 failed, 0 skipped\n")
	})

	t.Run("without a base URL the documents are fetched where the record points", func(t *testing.T) {
		_, record := stub(t, true)
		resolver := stubNameserver(t, record)
		code, stdout, _ := runArgs(t, "--agent-fqdn", fqdn, "--resolver", resolver)
		require.Equal(t, 1, code, "nothing serves https on the loopback address")
		assert.Contains(t, stdout, "target_unreachable: Get \"https://"+fqdn+"/.well-known/jwks.json\": dial tcp 127.0.0.1:443")
		assert.Contains(t, stdout, "target_unreachable: resolving "+zone+" through "+resolver+": no such host")
		assert.NotContains(t, stdout, "core\n", "only the spec suite runs")
	})
}

// stubCounting is stub with every registration and every submission to
// the events route counted.
func stubCounting(t *testing.T, registrations, submissions *int) (string, func() string) {
	t.Helper()
	url, record := stub(t, true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/v2/agent" {
			*registrations++
		}
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/events") {
			*submissions++
		}
		proxy, err := http.NewRequestWithContext(r.Context(), r.Method, url+r.URL.RequestURI(), r.Body)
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
	return srv.URL, record
}
