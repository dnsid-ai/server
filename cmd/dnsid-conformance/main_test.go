package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/mod/sumdb/note"

	"github.com/dnsid-ai/server/conformance"
	"github.com/dnsid-ai/server/conformance/scenarios"
)

// stub is a registry that answers the core suite the way dnsid-server
// does, without the server's code: health and version, the agent routes
// over in-memory maps, and each agent's JWKS on its own name. Signatures
// are checked; the scenarios' own tests cover the finer refusals against
// a fuller fake.
func stub(t *testing.T, healthy bool) string {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		if !healthy {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("GET /version", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"version":"test"}`))
	})
	_, entityKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	agents := &stubAgents{state: map[string]string{}, keys: map[string]ed25519.PublicKey{}, reasons: map[string]string{}, entityKey: entityKey, issued: map[string]stubEntry{}}
	mux.HandleFunc("POST /api/v1/agent", agents.create)
	mux.HandleFunc("GET /api/v1/agent", agents.list)
	mux.HandleFunc("GET /api/v1/agent/{fqdn}/status", agents.status)
	mux.HandleFunc("POST /api/v1/agent/{fqdn}/challenge", agents.challenge)
	mux.HandleFunc("POST /api/v1/agent/{fqdn}/record", agents.record)
	mux.HandleFunc("POST /api/v1/agent/{fqdn}/signature", agents.signature)
	mux.HandleFunc("GET /.well-known/jwks.json", agents.jwks)
	mux.HandleFunc("GET /api/v1/agent/{fqdn}/events", agents.events)
	mux.HandleFunc("POST /api/v1/agent/{fqdn}/revoke", agents.revoke)
	mux.HandleFunc("POST /api/v1/agent/{fqdn}/cancel", agents.cancel)
	mux.HandleFunc("GET /.well-known/dnsid-ek.json", agents.entityKeyDocument)
	mux.HandleFunc("GET /status/{fqdn}", agents.statusDocument)
	agents.registerOIDC(mux)
	mux.HandleFunc("POST /api/v1/agent/{fqdn}/tlog/issuance/prepare", agents.prepareIssuance)
	mux.HandleFunc("POST /api/v1/agent/{fqdn}/tlog/events", agents.submitEntry)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	agents.url = srv.URL
	agents.installLog(t, mux)
	stubRegistries.Store(srv.URL, agents)
	return srv.URL
}

// stubRegistries finds a stub's agents by its URL, for stubNameserver.
var stubRegistries sync.Map

// stubNameserver answers _dnsid TXT queries for the agents of the stub at
// url, over UDP and TCP on a free port, as dnsid-server's nameserver
// does; any other name is NXDOMAIN.
func stubNameserver(t *testing.T, url string) string {
	t.Helper()
	v, ok := stubRegistries.Load(url)
	if !ok {
		t.Fatalf("no stub at %s", url)
	}
	agents := v.(*stubAgents)
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		q := r.Question[0]
		domain, ok := strings.CutPrefix(strings.TrimSuffix(strings.ToLower(q.Name), "."), "_dnsid.")
		agents.mu.Lock()
		_, known := agents.state[domain]
		agents.mu.Unlock()
		switch {
		case !ok || !known:
			m.Rcode = dns.RcodeNameError
		case q.Qtype == dns.TypeTXT:
			v := agents.recordTXT(domain)
			var parts []string
			for len(v) > 255 {
				parts, v = append(parts, v[:255]), v[255:]
			}
			m.Answer = append(m.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60}, Txt: append(parts, v)})
		}
		_ = w.WriteMsg(m)
	})
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	udp := &dns.Server{PacketConn: pc, Handler: handler}
	tcp := &dns.Server{Listener: ln, Handler: handler}
	started := make(chan struct{}, 2)
	udp.NotifyStartedFunc = func() { started <- struct{}{} }
	tcp.NotifyStartedFunc = func() { started <- struct{}{} }
	go func() { _ = udp.ActivateAndServe() }()
	go func() { _ = tcp.ActivateAndServe() }()
	<-started
	<-started
	t.Cleanup(func() {
		_ = udp.Shutdown()
		_ = tcp.Shutdown()
	})
	return pc.LocalAddr().String()
}

// stubAgents is the agent half of stub. It maps each domain to its
// workflow status and holds the Ed25519 key each agent registered and
// the entity key that signs every record. It also keeps the history of
// every agent, oldest first; an event's index plus one is its id and the
// cursor.
type stubAgents struct {
	mu        sync.Mutex
	state     map[string]string
	keys      map[string]ed25519.PublicKey
	reasons   map[string]string
	history   []stubEvent
	entityKey ed25519.PrivateKey
	// url is where the stub is served; its log is at url/log.
	url string
	// log is the stub's tiled log: the entries in order, signed by a
	// note key under the origin derived from url.
	log       [][]byte
	logSigner note.Signer
	logOrigin string
	logVKey   string
	// issued is each agent's accepted ISSUANCE.
	issued map[string]stubEntry
}

// stubEntry is an accepted log entry and where the log holds it.
type stubEntry struct {
	entry []byte
	index uint64
}

type stubEvent struct {
	domain, typ string
	at          time.Time
}

const stubZone = "agents.example.test"

func (s *stubAgents) create(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name      string `json:"name"`
		Managed   bool   `json:"managed"`
		PublicKey struct {
			X string `json:"x"`
		} `json:"public_key"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	if !req.Managed {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"self_managed_disabled","message":"managed agents only"}`))
		return
	}
	domain := req.Name + "." + stubZone
	x, _ := base64.RawURLEncoding.DecodeString(req.PublicKey.X)
	s.mu.Lock()
	s.state[domain] = "VERIFICATION"
	s.keys[domain] = ed25519.PublicKey(x)
	s.history = append(s.history, stubEvent{domain, "REGISTRATION", time.Now()})
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"id": domain, "domain": domain, "domain_display": domain, "name": req.Name,
		"status": "VERIFICATION", "status_url": "http://" + r.Host + "/api/v1/agent/" + domain + "/status",
		"publication_config": s.publicationConfig(domain),
	})
}

// publicationConfig is where the stub says the agent's documents are:
// everything on the zone, its entity, except the log, which is on the
// stub's own URL so the runner can read it.
func (s *stubAgents) publicationConfig(domain string) map[string]any {
	return map[string]any{"publish_profile": "dnsid-draft-01", "governance_id": stubZone, "ku_url": kuURL(domain), "ek_url": ekURL, "log_ref": s.logRef(domain), "status_url": "https://" + stubZone + "/status/" + domain}
}

const ekURL = "https://" + stubZone + "/.well-known/dnsid-ek.json"

func (s *stubAgents) logRef(domain string) string {
	sum := sha256.Sum256([]byte("stream:" + domain))
	return "c2sp-tlog:testnet:" + s.url + "/log#" + base64.RawURLEncoding.EncodeToString(sum[:16])
}

// canonicalRecord is the agent's unsigned record in the draft-01 signing
// form: every tag sorted by name.
func (s *stubAgents) canonicalRecord(domain string) string {
	return "ek=" + ekURL + ";gi=" + stubZone + ";ku=" + kuURL(domain) + ";lr=" + s.logRef(domain) + ";su=https://" + stubZone + "/status/" + domain + ";v=dnsid-draft-01"
}

func (s *stubAgents) record(w http.ResponseWriter, r *http.Request) {
	domain, _, ok := s.lookup(w, r)
	if !ok {
		return
	}
	var req struct {
		SigningKid string `json:"signingKid"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	tags := map[string]string{"v": "dnsid-draft-01", "ek": ekURL, "gi": stubZone, "ku": kuURL(domain), "lr": s.logRef(domain), "su": "https://" + stubZone + "/status/" + domain}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"fqdn": domain, "canonicalContent": s.canonicalRecord(domain), "signingKid": req.SigningKid, "tags": tags})
}

func (s *stubAgents) signature(w http.ResponseWriter, r *http.Request) {
	domain, status, ok := s.lookup(w, r)
	if !ok {
		return
	}
	var req struct {
		Signature string `json:"signature"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	content := s.canonicalRecord(domain)
	if req.Signature != "" {
		sig, err := base64.RawURLEncoding.DecodeString(req.Signature)
		if err != nil || !ed25519.Verify(s.entityKey.Public().(ed25519.PublicKey), []byte(content), sig) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"signature_invalid","message":"not the entity key's signature"}`))
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"fqdn": domain, "status": status, "records": []any{map[string]any{"name": "_dnsid." + domain, "type": "TXT", "value": s.recordTXT(domain), "ttl": 60}}})
}

// statusDocument serves the su document on the zone's name: the
// specification state and the last transition.
func (s *stubAgents) statusDocument(w http.ResponseWriter, r *http.Request) {
	if !strings.EqualFold(strings.TrimSuffix(r.Host, "."), stubZone) {
		http.NotFound(w, r)
		return
	}
	domain, status, ok := s.lookup(w, r)
	if !ok {
		return
	}
	state := map[string]string{"VERIFICATION": "PROVISIONING", "READY": "ACTIVE"}[status]
	if state == "" {
		state = status
	}
	s.mu.Lock()
	reason := s.reasons[domain]
	s.mu.Unlock()
	doc := map[string]any{"state": state, "lastTransitionAt": time.Now()}
	if reason != "" {
		doc["revocationReason"] = reason
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(doc)
}

// recordTXT is the agent's signed record as the stub publishes it.
func (s *stubAgents) recordTXT(domain string) string {
	sg := base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.entityKey, []byte(s.canonicalRecord(domain))))
	return "v=dnsid-draft-01;ek=" + ekURL + ";gi=" + stubZone + ";ku=" + kuURL(domain) + ";lr=" + s.logRef(domain) + ";sg=" + sg + ";su=https://" + stubZone + "/status/" + domain
}

// entityKeyDocument serves the entity key on the zone's name, kid the
// RFC 7638 thumbprint.
func (s *stubAgents) entityKeyDocument(w http.ResponseWriter, r *http.Request) {
	if !strings.EqualFold(strings.TrimSuffix(r.Host, "."), stubZone) {
		http.NotFound(w, r)
		return
	}
	pub := s.entityKey.Public().(ed25519.PublicKey)
	x := base64.RawURLEncoding.EncodeToString(pub)
	sum := sha256.Sum256([]byte(`{"crv":"Ed25519","kty":"OKP","x":"` + x + `"}`))
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]string{
		"kty": "OKP", "crv": "Ed25519", "x": x, "use": "sig", "alg": "EdDSA", "kid": base64.RawURLEncoding.EncodeToString(sum[:]),
	}}})
}

// kuURL is where the stub serves an agent's operational key: on the
// agent's own name, as the draft requires.
func kuURL(domain string) string {
	return "https://" + domain + "/.well-known/jwks.json"
}

// jwks serves the key of the agent the request's Host names, with the kid
// the draft-01 profile requires: the RFC 7638 thumbprint.
func (s *stubAgents) jwks(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	key, ok := s.keys[strings.ToLower(r.Host)]
	revoked := s.state[strings.ToLower(r.Host)] == "REVOKED"
	s.mu.Unlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	if revoked {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusGone)
		_, _ = w.Write([]byte(`{"status":"revoked"}`))
		return
	}
	x := base64.RawURLEncoding.EncodeToString(key)
	sum := sha256.Sum256([]byte(`{"crv":"Ed25519","kty":"OKP","x":"` + x + `"}`))
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]string{
		"kty": "OKP", "crv": "Ed25519", "x": x, "use": "sig", "alg": "EdDSA", "kid": base64.RawURLEncoding.EncodeToString(sum[:]),
	}}})
}

func (s *stubAgents) lookup(w http.ResponseWriter, r *http.Request) (string, string, bool) {
	domain := r.PathValue("fqdn")
	s.mu.Lock()
	status, ok := s.state[domain]
	s.mu.Unlock()
	if !ok {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"agent_not_found","message":"no such agent"}`))
	}
	return domain, status, ok
}

func (s *stubAgents) status(w http.ResponseWriter, r *http.Request) {
	domain, status, ok := s.lookup(w, r)
	if !ok {
		return
	}
	now := time.Now()
	resp := map[string]any{
		"id": domain, "domain": domain, "domain_display": domain, "environment": "production",
		"status": status, "status_url": "http://" + r.Host + r.URL.Path, "managed": "dnsid", "dns_published": status == "VERIFICATION" || status == "READY",
		"protocolStatus":     map[string]any{"state": "ACTIVE", "lastTransitionAt": now},
		"publication_config": s.publicationConfig(domain),
		"created_at":         now, "updated_at": now,
	}
	if status == "VERIFICATION" {
		resp["protocolStatus"] = map[string]any{"state": "PROVISIONING", "lastTransitionAt": now}
		resp["challenge"] = "nonce-" + domain
		resp["challenge_expires_at"] = now.Add(10 * time.Minute)
	}
	if status == "REVOKED" {
		s.mu.Lock()
		resp["protocolStatus"] = map[string]any{"state": "REVOKED", "lastTransitionAt": now, "revocationReason": s.reasons[domain]}
		s.mu.Unlock()
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *stubAgents) challenge(w http.ResponseWriter, r *http.Request) {
	domain, status, ok := s.lookup(w, r)
	if !ok {
		return
	}
	var req struct {
		Nonce     string `json:"nonce"`
		Signature string `json:"signature"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	sig, _ := base64.RawURLEncoding.DecodeString(req.Signature)
	s.mu.Lock()
	key := s.keys[domain]
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch {
	case status != "VERIFICATION":
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":"agent_not_provisioning","message":"already answered"}`))
	case req.Nonce != "nonce-"+domain:
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"challenge_mismatch","message":"wrong or missing nonce"}`))
	case len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, []byte(req.Nonce), sig):
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"signature_invalid","message":"bad signature"}`))
	default:
		s.mu.Lock()
		s.state[domain] = "READY"
		s.history = append(s.history, stubEvent{domain, "ISSUANCE", time.Now()})
		s.mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}
}

func (s *stubAgents) list(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_request","message":"limit must be at least 1"}`))
			return
		}
		limit = n
	}
	after := r.URL.Query().Get("cursor")
	s.mu.Lock()
	defer s.mu.Unlock()
	domains := slices.Sorted(maps.Keys(s.state))
	items := []map[string]any{}
	resp := map[string]any{"agents": items}
	for _, d := range domains {
		if d <= after {
			continue
		}
		if len(items) == limit {
			resp["next_cursor"] = items[len(items)-1]["domain"]
			break
		}
		items = append(items, map[string]any{"id": d, "domain": d, "domain_display": d, "environment": "production", "status": s.state[d], "created_at": time.Now(), "updated_at": time.Now()})
	}
	resp["agents"] = items
	_ = json.NewEncoder(w).Encode(resp)
}

// end revokes the agent and answers the lifecycle shape.
func (s *stubAgents) end(w http.ResponseWriter, domain, reason string) {
	s.mu.Lock()
	s.state[domain] = "REVOKED"
	s.reasons[domain] = reason
	s.history = append(s.history, stubEvent{domain, "REVOCATION", time.Now()})
	s.logRevocation(domain, reason)
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"id": domain, "status": "REVOKED"})
}

func (s *stubAgents) revoke(w http.ResponseWriter, r *http.Request) {
	domain, status, ok := s.lookup(w, r)
	if !ok {
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	reason := map[string]string{"owner_request": "cessationOfOperation", "key_compromise": "keyCompromise"}[req.Reason]
	w.Header().Set("Content-Type", "application/json")
	switch {
	case reason == "":
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_request","message":"unknown reason"}`))
	case status == "REVOKED":
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":"agent_revoked","message":"already revoked"}`))
	default:
		s.end(w, domain, reason)
	}
}

func (s *stubAgents) cancel(w http.ResponseWriter, r *http.Request) {
	domain, status, ok := s.lookup(w, r)
	if !ok {
		return
	}
	if status != "VERIFICATION" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":"agent_not_provisioning","message":"not cancellable"}`))
		return
	}
	s.end(w, domain, "cessationOfOperation")
}

func (s *stubAgents) events(w http.ResponseWriter, r *http.Request) {
	domain, _, ok := s.lookup(w, r)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_request","message":"limit must be at least 1"}`))
			return
		}
		limit = n
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	before := len(s.history) + 1
	if raw := r.URL.Query().Get("cursor"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_cursor","message":"unknown cursor"}`))
			return
		}
		before = min(n, before)
	}
	events := []map[string]any{}
	resp := map[string]any{"events": events}
	for i := before - 2; i >= 0; i-- {
		if s.history[i].domain != domain {
			continue
		}
		if len(events) == limit {
			resp["next_cursor"] = strconv.Itoa(i + 2)
			break
		}
		events = append(events, map[string]any{"id": strconv.Itoa(i + 1), "agent_id": domain, "event_type": s.history[i].typ, "created_at": s.history[i].at})
	}
	resp["events"] = events
	_ = json.NewEncoder(w).Encode(resp)
}

// coreCount is how many scenarios the core suite has, so the assertions
// that use it need no edit when a step adds one.
func coreCount() int {
	n := 0
	for _, sc := range scenarios.All() {
		if sc.Suite == conformance.SuiteCore {
			n++
		}
	}
	return n
}

func runArgs(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	code = run(t.Context(), append([]string{"dnsid-conformance"}, args...), &out, &errb)
	return code, out.String(), errb.String()
}

func TestExitCodes(t *testing.T) {
	healthy := stub(t, true)
	stubDNS := stubNameserver(t, healthy)
	broken := stub(t, false)
	down := httptest.NewServer(http.NotFoundHandler())
	downURL := down.URL
	down.Close()

	cases := []struct {
		name string
		args []string
		code int
	}{
		{"pass", []string{"--base-url", healthy, "--suite", "core"}, exitOK},
		{"pass release", []string{"--base-url", healthy, "--suite", "core", "--release"}, exitOK},
		{"fail", []string{"--base-url", broken, "--suite", "core"}, exitFail},
		{"unreachable", []string{"--base-url", downURL, "--suite", "core"}, exitUnreachable},
		{"unreachable with release", []string{"--base-url", downURL, "--suite", "core", "--release"}, exitUnreachable},
		{"skip is fine without release", []string{"--base-url", healthy, "--suite", "core", "--skip", "server-health"}, exitOK},
		{"skip fails release", []string{"--base-url", healthy, "--suite", "core", "--skip", "server-health", "--release"}, exitFail},
		{"unknown skip", []string{"--base-url", healthy, "--suite", "core", "--skip", "server-healt"}, exitUsage},
		{"no base url", []string{"--suite", "core"}, exitUsage},
		{"base url without scheme", []string{"--base-url", "localhost:8080"}, exitUsage},
		{"base url with wrong scheme", []string{"--base-url", "ftp://localhost:8080"}, exitUsage},
		{"log url without scheme", []string{"--base-url", healthy, "--suite", "core", "--log-url", "localhost:8080/log"}, exitUsage},
		{"log url with query", []string{"--base-url", healthy, "--suite", "core", "--log-url", "http://localhost:8080/log?x=1"}, exitUsage},
		{"log url accepted", []string{"--base-url", healthy, "--suite", "core", "--log-url", healthy + "/log/"}, exitOK},
		{"spec suite with the stub nameserver", []string{"--base-url", healthy, "--resolver", stubDNS, "--suite", "spec", "--skip", "log-checkpoint", "--skip", "log-tiles"}, exitOK},
		{"spec suite without a resolver fails on the record", []string{"--base-url", healthy, "--suite", "spec", "--skip", "log-checkpoint", "--skip", "log-tiles"}, exitFail},
		{"unknown suite", []string{"--base-url", healthy, "--suite", "nope"}, exitUsage},
		{"unknown flag", []string{"--base-url", healthy, "--bogus"}, exitUsage},
		{"stray argument", []string{"--base-url", healthy, "extra"}, exitUsage},
		{"list needs no base url", []string{"--list"}, exitOK},
		{"ca file that does not exist", []string{"--base-url", healthy, "--suite", "core", "--ca-file", filepath.Join(t.TempDir(), "none.pem")}, exitUsage},
		{"ca file without a certificate", []string{"--base-url", healthy, "--suite", "core", "--ca-file", writeFile(t, "empty.pem", "not a certificate")}, exitUsage},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, _, stderr := runArgs(t, tc.args...)
			if code != tc.code {
				t.Fatalf("exit %d, want %d; stderr: %s", code, tc.code, stderr)
			}
		})
	}
}

func TestUsageErrorIsPrintedOnce(t *testing.T) {
	_, stdout, stderr := runArgs(t, "--bogus")
	if n := strings.Count(stderr, "bogus"); n != 1 {
		t.Fatalf("the usage error appears %d times on stderr, want 1:\n%s", n, stderr)
	}
	if strings.Contains(stderr, "USAGE:") || stdout != "" {
		t.Fatalf("a usage error should not dump the help text; stdout %q stderr %q", stdout, stderr)
	}
}

func TestDuplicateSuiteRunsOnce(t *testing.T) {
	code, stdout, _ := runArgs(t, "--base-url", stub(t, true), "--suite", "core", "--suite", "core")
	if code != exitOK || strings.Count(stdout, "server-health") != 1 || !strings.Contains(stdout, fmt.Sprintf("%d passed,", coreCount())) {
		t.Fatalf("exit %d stdout:\n%s", code, stdout)
	}
}

func TestInterruptedRunExits130(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var out, errb bytes.Buffer
	code := run(ctx, []string{"dnsid-conformance", "--base-url", stub(t, true), "--suite", "core"}, &out, &errb)
	if code != exitInterrupted || !strings.Contains(errb.String(), "interrupted") {
		t.Fatalf("exit %d stderr %q", code, errb.String())
	}
}

func TestFormatsAndOutput(t *testing.T) {
	url := stub(t, true)

	t.Run("pretty by default", func(t *testing.T) {
		code, stdout, _ := runArgs(t, "--base-url", url, "--suite", "core")
		if code != exitOK || !strings.HasPrefix(stdout, "dnsid-conformance target ") || strings.Contains(stdout, "\x1b[") {
			t.Fatalf("exit %d stdout %q", code, stdout)
		}
		if !regexp.MustCompile(`server-health +PASS`).MatchString(stdout) || !strings.Contains(stdout, fmt.Sprintf("%d passed, 0 failed, 0 precondition, 0 skipped", coreCount())) {
			t.Fatalf("pretty output:\n%s", stdout)
		}
	})

	t.Run("json", func(t *testing.T) {
		code, stdout, _ := runArgs(t, "--base-url", url, "--suite", "core", "--format", "json")
		if code != exitOK {
			t.Fatalf("exit %d", code)
		}
		var report struct {
			Target string `json:"target"`
			Suites []struct {
				Scenarios []struct{ ID, Status string } `json:"scenarios"`
			} `json:"suites"`
		}
		if err := json.Unmarshal([]byte(stdout), &report); err != nil {
			t.Fatalf("%v\n%s", err, stdout)
		}
		if report.Target != url || report.Suites[0].Scenarios[0].Status != "PASS" {
			t.Fatalf("report = %+v", report)
		}
	})

	t.Run("markdown to a file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "report.md")
		code, stdout, _ := runArgs(t, "--base-url", url, "--suite", "core", "--format", "markdown", "-o", path)
		md, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(md), "| `server-health` | PASS |") {
			t.Fatalf("markdown report:\n%s", md)
		}
		want := fmt.Sprintf("report written to %q (%d B)\n", path, len(md))
		if code != exitOK || stdout != want {
			t.Fatalf("exit %d stdout %q, want %q", code, stdout, want)
		}
	})

	t.Run("unknown format", func(t *testing.T) {
		code, _, stderr := runArgs(t, "--base-url", url, "--suite", "core", "--format", "yaml")
		if code != exitUsage || !strings.Contains(stderr, "unknown format") {
			t.Fatalf("exit %d stderr %q", code, stderr)
		}
	})

	t.Run("unwritable output", func(t *testing.T) {
		code, _, _ := runArgs(t, "--base-url", url, "--suite", "core", "--output", filepath.Join(t.TempDir(), "missing", "r.txt"))
		if code != exitFail {
			t.Fatalf("exit %d, want %d", code, exitFail)
		}
	})
}

func TestList(t *testing.T) {
	t.Run("pretty", func(t *testing.T) {
		code, stdout, _ := runArgs(t, "--list")
		if code != exitOK || !strings.Contains(stdout, "core\n  server-health  required\n    health-ok, version-reported\n") {
			t.Fatalf("exit %d stdout %q", code, stdout)
		}
	})

	t.Run("filtered by suite", func(t *testing.T) {
		code, stdout, _ := runArgs(t, "--list", "--suite", "auth")
		if code != exitOK || strings.Contains(stdout, "server-health") {
			t.Fatalf("exit %d stdout %q", code, stdout)
		}
	})

	t.Run("json", func(t *testing.T) {
		code, stdout, _ := runArgs(t, "--list", "--suite", "core", "--format", "json")
		if code != exitOK {
			t.Fatalf("exit %d", code)
		}
		var list []struct {
			ID    string   `json:"id"`
			Suite string   `json:"suite"`
			Steps []string `json:"steps"`
		}
		if err := json.Unmarshal([]byte(stdout), &list); err != nil {
			t.Fatalf("%v\n%s", err, stdout)
		}
		if len(list) != coreCount() || list[0].ID != "server-health" || list[0].Suite != "core" || len(list[0].Steps) != 2 {
			t.Fatalf("list = %+v", list)
		}
	})

	t.Run("markdown", func(t *testing.T) {
		code, stdout, _ := runArgs(t, "--list", "--format", "markdown")
		if code != exitOK || !strings.Contains(stdout, "| core | `server-health` | - | required | health-ok, version-reported |") {
			t.Fatalf("exit %d stdout %q", code, stdout)
		}
	})

	t.Run("to a file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "list.txt")
		code, stdout, _ := runArgs(t, "--list", "--output", path)
		if code != exitOK || !strings.HasPrefix(stdout, "scenario list written to ") || !strings.Contains(stdout, path) {
			t.Fatalf("exit %d stdout %q", code, stdout)
		}
		if listed, err := os.ReadFile(path); err != nil || !strings.Contains(string(listed), "server-health") {
			t.Fatalf("list file = %q, %v", listed, err)
		}
	})

	t.Run("unknown suite", func(t *testing.T) {
		if code, _, _ := runArgs(t, "--list", "--suite", "nope"); code != exitUsage {
			t.Fatalf("exit %d", code)
		}
	})
}

func TestResolveLogURL(t *testing.T) {
	cases := []struct {
		raw, want string
		wantErr   bool
	}{
		{"", "", false},
		{"https://log.example/log", "https://log.example/log", false},
		{"https://log.example/log/", "https://log.example/log", false},
		{"https://log.example", "https://log.example", false},
		{"log.example/log", "", true},
		{"ftp://log.example/log", "", true},
		{"https://log.example/log#x", "", true},
	}
	for _, tc := range cases {
		got, err := resolveLogURL(tc.raw)
		if (err != nil) != tc.wantErr || got != tc.want {
			t.Errorf("resolveLogURL(%q) = %q, %v; want %q, err %v", tc.raw, got, err, tc.want, tc.wantErr)
		}
	}
}

func TestHumanSize(t *testing.T) {
	cases := []struct {
		n    int64
		want string
	}{
		{0, "0 B"},
		{999, "999 B"},
		{1000, "1.0 kB"},
		{1536, "1.5 kB"},
		{1_000_000, "1.0 MB"},
		{5_250_000, "5.2 MB"},
	}
	for _, tc := range cases {
		t.Run(tc.want, func(t *testing.T) {
			if got := humanSize(tc.n); got != tc.want {
				t.Fatalf("humanSize(%d) = %q, want %q", tc.n, got, tc.want)
			}
		})
	}
}

// TestSelfManagedSuite checks the runner's side of the self-managed
// suite. --new-self-managed-ca writes a CA and nothing else. Against a
// registry with the feature off the suite is two preconditions, whether
// or not the runner has a host to serve, and --release does not fail on
// them since the scenarios are optional. A bad CA directory or listen
// address is a usage error.
func TestSelfManagedSuite(t *testing.T) {
	url := stub(t, true)
	dir := filepath.Join(t.TempDir(), "ca")

	t.Run("new ca needs a dir", func(t *testing.T) {
		if code, _, stderr := runArgs(t, "--new-self-managed-ca"); code != exitUsage || !strings.Contains(stderr, "self-managed-ca-dir") {
			t.Fatalf("exit %d stderr %q", code, stderr)
		}
	})

	t.Run("new ca", func(t *testing.T) {
		code, stdout, stderr := runArgs(t, "--new-self-managed-ca", "--self-managed-ca-dir", dir)
		if code != exitOK || !strings.Contains(stdout, dir) {
			t.Fatalf("exit %d stdout %q stderr %q", code, stdout, stderr)
		}
		if _, err := conformance.LoadSelfManagedCA(filepath.Join(dir, selfManagedCACertFile), filepath.Join(dir, selfManagedCAKeyFile)); err != nil {
			t.Fatal(err)
		}
	})

	for name, args := range map[string][]string{
		"without a host": {"--base-url", url, "--suite", "self-managed", "--release"},
		"with a host":    {"--base-url", url, "--suite", "self-managed", "--release", "--self-managed-ca-dir", dir, "--self-managed-listen", "127.0.0.1:0"},
	} {
		t.Run(name, func(t *testing.T) {
			code, stdout, stderr := runArgs(t, args...)
			if code != exitOK || !strings.Contains(stdout, "0 passed, 0 failed, 2 precondition, 0 skipped") {
				t.Fatalf("exit %d stdout:\n%s\nstderr: %s", code, stdout, stderr)
			}
			if name == "with a host" && !strings.Contains(stdout, "self_managed_disabled") {
				t.Fatalf("the host was served but the feature's precondition was not reported:\n%s", stdout)
			}
		})
	}

	t.Run("missing ca dir", func(t *testing.T) {
		if code, _, _ := runArgs(t, "--base-url", url, "--suite", "self-managed", "--self-managed-ca-dir", filepath.Join(dir, "nope")); code != exitUsage {
			t.Fatalf("exit %d, want %d", code, exitUsage)
		}
	})

	t.Run("bad listen address", func(t *testing.T) {
		if code, _, _ := runArgs(t, "--base-url", url, "--suite", "self-managed", "--self-managed-ca-dir", dir, "--self-managed-listen", "nope"); code != exitUsage {
			t.Fatalf("exit %d, want %d", code, exitUsage)
		}
	})

	t.Run("other suites do not listen", func(t *testing.T) {
		if code, _, _ := runArgs(t, "--base-url", url, "--suite", "core", "--self-managed-ca-dir", dir, "--self-managed-listen", "nope"); code != exitOK {
			t.Fatalf("exit %d, want %d: the core suite should not touch the self-managed host", code, exitOK)
		}
	})
}

func TestFlagsFromEnvironment(t *testing.T) {
	t.Setenv("DNSID_CONFORMANCE_BASE_URL", stub(t, false))
	t.Setenv("DNSID_CONFORMANCE_SUITE", "core")
	t.Setenv("DNSID_CONFORMANCE_FORMAT", "json")
	code, stdout, _ := runArgs(t)
	if code != exitFail || !strings.Contains(stdout, `"status": "FAIL"`) {
		t.Fatalf("exit %d stdout %s", code, stdout)
	}
}

// writeFile writes content to a file of the name in a fresh temporary
// directory and returns its path.
func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestCAFile runs the health scenario against a TLS stub whose
// certificate the runner trusts only through --ca-file: without the file
// the handshake fails, which the harness reports as the target's
// behaviour, a FAIL; with it the scenario passes.
func TestCAFile(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/health":
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case "/version":
			_, _ = w.Write([]byte(`{"version":"test"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	caFile := writeFile(t, "ca.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})))

	code, _, stderr := runArgs(t, "--base-url", srv.URL, "--suite", "core", "--skip", "agent-register", "--skip", "agent-challenge", "--skip", "agent-jwks", "--skip", "identity-record", "--skip", "agent-events", "--skip", "list-agents", "--skip", "agent-lifecycle")
	if code != exitFail {
		t.Fatalf("without --ca-file: exit %d, want %d; stderr %s", code, exitFail, stderr)
	}
	code, stdout, stderr := runArgs(t, "--base-url", srv.URL, "--suite", "core", "--ca-file", caFile, "--skip", "agent-register", "--skip", "agent-challenge", "--skip", "agent-jwks", "--skip", "identity-record", "--skip", "agent-events", "--skip", "list-agents", "--skip", "agent-lifecycle")
	if code != exitOK || !strings.Contains(stdout, "server-health") {
		t.Fatalf("with --ca-file: exit %d, want 0; stdout %s stderr %s", code, stdout, stderr)
	}
}
