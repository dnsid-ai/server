package scenarios_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"

	"github.com/dnsid-ai/server/conformance"
	"github.com/dnsid-ai/server/conformance/scenarios"
)

// fakeRegistry is a registry that answers the agent and API-key routes
// the way this server does, with knobs to make it answer wrongly. It is
// the scenarios' test double; the real server never appears in these
// tests. Every /api/v1 request needs a bearer key: adminKey is the one
// the target is given, and keys the scenario creates are added to keys.
type fakeRegistry struct {
	zone string
	mu   sync.Mutex
	// agents by domain.
	agents map[string]*fakeAgent
	// keys by the key string itself; adminKey is always present.
	keys     map[string]*fakeKey
	adminKey string
	// events across every agent, oldest first; the index plus one is the
	// event's id and the paging cursor.
	events []fakeEvent
	// entityKey signs every record; its public half is the ek document,
	// served on the zone, the fake's entity.
	entityKey ed25519.PrivateKey
	// url is where the fake is served; its log is at url/log and every
	// agent's log_ref names it.
	url string
	log fakeLog

	// Defects, each off by default.
	createStatus   int    // status to answer create with instead of 201
	omitID         bool   // leave id out of the create response
	createState    string // status to report on create instead of VERIFICATION
	ignoreName     bool   // assign a name unrelated to the requested one
	omitChallenge  bool   // status never shows a challenge
	expiredAt      bool   // challenge_expires_at in the past
	wrongState     string // protocolStatus.state to report while provisioning
	acceptAny      bool   // accept any signature
	acceptReplay   bool   // accept a second answer
	acceptNoNonce  bool   // accept an answer without a nonce
	stayProvision  bool   // never move to READY
	unknownIs      int    // status for an unknown agent instead of 404
	challengeState string // protocolStatus.state to report after the answer
	omitKuURL      bool   // publication_config.ku_url left empty
	kuURLHost      string // host to put in ku_url instead of the agent's name
	jwksStatus     int    // status to answer the JWKS with instead of 200
	jwksBody       string // body to serve instead of the JWKS
	jwksKeys       int    // keys to serve instead of 1
	jwksKid        string // kid to serve instead of the thumbprint; "-" omits it
	jwksOmitAlg    bool   // leave alg out of the key
	jwksOtherKey   bool   // serve a key the agent did not register

	// jwksHosts records the Host of every JWKS request.
	jwksHosts []string

	// Event defects.
	noEvents     bool // never record an event
	noIssuance   bool // record nothing on activation
	oldestFirst  bool // list events oldest first
	stuckCursor  bool // next_cursor always points at the first page
	alwaysCursor bool // next_cursor even on the last page
	acceptLimit0 bool // limit=0 is answered 200
	acceptCursor bool // an unknown cursor is answered 200

	// API-key defects.
	noAuth          bool   // a request with no key is an admin
	keyCreateStatus int    // status to answer key creation with instead of 201
	omitKey         bool   // leave the key out of the create response
	keyRole         string // role to report on create instead of the requested one
	listShowsKey    bool   // the listing includes each key's secret
	listEmpty       bool   // the listing never shows anything
	memberIsNobody  bool   // a member key is refused everywhere
	memberIsAdmin   bool   // a member key may call admin routes
	revokeStatus    int    // status to answer a revoke with instead of 204
	keepRevoked     bool   // a revoked key keeps authenticating
	revokeTwice     bool   // revoking a revoked key answers 204 again

	// Record defects.
	omitEkURL        bool   // publication_config.ek_url left empty
	ekURLHost        string // host to put in ek_url instead of the entity
	ekStatus         int    // status to answer the ek document with instead of 200
	ekOmitKid        bool   // leave kid out of the ek key
	ekOtherKey       bool   // serve a key other than the one that signs
	recordStatus     int    // status to answer the record route with instead of 200
	recordKid        string // signingKid to echo instead of the requested one
	recordDropTag    string // leave this tag out of the canonical content
	recordKuHost     string // host to put in ku instead of the agent's name
	recordUnsorted   bool   // canonical content not in canonical order
	signStatus       int    // status to answer the signature route with instead of 200
	signOtherKey     bool   // sign with a key the ek document does not serve
	signNoRecords    bool   // answer the signature route with no records
	signWrongName    bool   // publish at the agent's name, not _dnsid.<name>
	signOtherContent bool   // sign a record with a tag the canonical content lacked
	acceptAnySig     bool   // accept a signature by any key
	recordUnknownIs  int    // status for an unknown agent on the record route instead of 404

	// Record publication defects.
	unpublished       bool // the nameserver answers no record
	twoRecords        bool // the nameserver answers two records
	neverPublished    bool // dns_published is always false
	unpublishedActive bool // dns_published is false once ACTIVE
	resignOtherKey    bool // the signature route signs with another key once ACTIVE
	ekIsKu            bool // the ek document serves the agent's operational key, which also signs the record

	// Status document defects.
	suStatus      int    // status to answer the su document with instead of 200
	suBody        string // body to serve instead of the document
	suState       string // state to report instead of the agent's
	suOmitTime    bool   // leave lastTransitionAt out
	suFuture      bool   // lastTransitionAt in the future
	suOmitReason  bool   // leave revocationReason out of a REVOKED document
	suContentType string // Content-Type to serve instead of application/json
	suWrongHost   bool   // serve the document only on another host

	// Reject defects.
	rejectStatus         int    // status to answer reject with instead of 200
	rejectAs             string // status to report in the reject answer instead of REVOKED
	rejectNoop           bool   // reject answers but changes nothing
	rejectReason         string // revocationReason to report instead of policyViolation
	rejectKeepsChallenge bool   // a rejected agent keeps showing its challenge
	rejectAny            bool   // reject is accepted whatever the state
	rejectActive         bool   // reject is accepted for an ACTIVE agent

	// Lifecycle defects.
	agentRevokeStatus string // status to answer revoke with instead of REVOKED
	revokeState       string // protocolStatus.state after a revocation
	omitReason        bool   // protocolStatus.revocationReason left out
	wrongReason       string // revocationReason reported for owner_request
	noTombstone       bool   // keep serving the key after revocation
	tombstoneCode     int    // status of the tombstone instead of 410
	tombstoneBody     string // body of the tombstone instead of {"status":"revoked"}
	agentRevokeTwice  bool   // a second revocation is answered 200
	noRevocation      bool   // record no REVOCATION event
	cancelAny         bool   // cancel an ACTIVE agent too
	cancelKeeps       bool   // a cancelled agent's challenge still answers
	anyReason         bool   // accept any revoke reason
	cancelStatus      string // status to answer cancel with instead of REVOKED

	// Retire defects.
	retireStatus    string // status to answer retire with instead of RETIRED
	retireNoop      bool   // retire answers but changes nothing
	retireOnce      bool   // a second retirement is refused
	retireMoves     bool   // a second retirement moves lastTransitionAt
	revokeRetired   bool   // a retired agent can be revoked
	cancelRetired   bool   // a retired agent can be cancelled
	retireTombstone bool   // a retired agent's key is gone
	noRetirement    bool   // record no RETIREMENT event
	retireTwice     bool   // record a RETIREMENT event on every retirement
	retireAny       bool   // retire from any state

	// List defects.
	listHides    bool // the newest agent is never listed
	listRepeats  bool // every page starts again from the first agent
	listNoLimit  bool // limit is ignored
	listNoCursor bool // next_cursor is never given

	// OIDC token defects. jtis remembers every assertion exchanged.
	jtis             map[string]bool
	noOIDC           bool   // serve no discovery document
	tokenRefuseAll   bool   // refuse every assertion
	tokenAnySig      bool   // accept an assertion whose signature does not verify
	tokenAnyAudience bool   // accept an assertion addressed to any issuer
	tokenReplay      bool   // accept an assertion a second time
	tokenUnverified  bool   // mint for a PROVISIONING agent
	tokenForRevoked  bool   // mint for a REVOKED agent
	tokenForRetired  bool   // mint for a RETIRED agent
	tokenRefusalCode string // code of a refusal instead of invalid_grant
	tokenRefusalHTTP int    // status of a refusal instead of 400
	tokenNoReason    bool   // refuse with no error_description
	tokenStateless   bool   // refuse a revoked or retired agent without naming the state
	tokenIss         string // iss claim instead of the issuer
	tokenSub         string // sub claim instead of the agent
	tokenAud         any    // aud claim instead of the requested audience
	tokenNoJTI       bool   // leave jti out of the token
	tokenExpired     bool   // exp in the past
	tokenAlg         string // alg header instead of RS256
	tokenNoKid       bool   // leave kid out of the header
	tokenExtraHeader bool   // an extra header member
	tokenOtherKey    bool   // sign with a key the issuer JWKS does not hold
	tokenType        string // token_type instead of Bearer
	tokenNoAccess    bool   // leave access_token out of the answer
	tokenScope       string // scope instead of the requested one

	// Self-managed agents: where the runner's host listens and the CA it
	// is trusted through, set by selfManagedTarget; and the defects.
	hostAddr              string
	hostCA                *x509.CertPool
	selfManagedOff        bool // self-managed registration is refused, as by default
	selfManagedRename     bool // the agent gets a name under the zone, not its own
	managedWrong          bool // a self-managed agent's status says dnsid
	kuURLHTTP             bool // a self-managed agent's ku_url is http
	domainOptional        bool // a self-managed registration without a domain is accepted
	claimsSelfManaged     bool // the JWKS is served on a self-managed agent's name too
	noFetch               bool // the challenge is accepted without fetching the hosted key
	neverFetches          bool // every fetch is reported as failed
	acceptMismatch        bool // a hosted key other than the registered one is accepted
	skipTLSVerify         bool // the fetch does not check the host's certificate
	mismatchAsUnreachable bool // a mismatch is reported with the unreachable code
	// Log write defects.
	logRefPrefix       string // log prefix to name in log_ref instead of the fake's own log
	prepareStatus      int    // status to answer prepare with instead of 200
	prepareOtherLR     bool   // the lr header names another stream
	prepareForOther    string // the prepared ISSUANCE names this fqdn
	prepareGI          string // the prepared ISSUANCE names this gi
	prepareOtherKu     bool   // the prepared ISSUANCE embeds a key the agent did not register
	prepareNoEntitySig bool   // the prepared ISSUANCE carries no entity signature
	prepareWithOpSig   bool   // the prepared ISSUANCE already carries an op signature
	submitState        string // state to report instead of accepted
	submitWrongHash    bool   // entry_hash is not the hash of the bytes
	submitOmitIndex    bool   // index left out of the result
	submitWrongLR      bool   // lr names another index
	submitWrongKeyID   bool   // key_id names another key
	logDropsEntry      bool   // an accepted entry is not in the log
	logOtherBytes      bool   // the log holds other bytes at the index
	resubmitRefused    bool   // the same bytes again are 409
	resubmitNewIndex   bool   // the same bytes again get a new index
	issueTwice         bool   // a second ISSUANCE can be prepared
	acceptTampered     bool   // an entry is accepted without verification
	tlogAnyState       bool   // prepare and submit for an agent in any state
	issueAs            string // issue stores an entry of this type
	issueBadSig        bool   // issue stores an entry with a broken countersignature
	noLogEnd           bool   // no entry on revocation or retirement
	logEndTwice        bool   // an entry on every retirement, the second one too
	logWrongReason     bool   // the REVOCATION entry carries another reason
	logUnsigned        bool   // the REVOCATION entry carries no entity signature
	logBadSig          bool   // the end entry's entity signature is broken
	logBadChain        bool   // the end entry names another previous event

	// Key rotation defects.
	rotateStatus      int  // status to answer the rotation prepare with instead of 200
	rotatePrevThumb   bool // the prepared rotation names the new key as previous
	rotateOtherKey    bool // the prepared rotation carries a key the agent did not send
	noRotationEvent   bool // record no KEY_ROTATION event
	noLogRotation     bool // the accepted rotation is not in the log
	rotateAnyPrevious bool // any previous_key_id is accepted
	rotateSameKey     bool // a rotation to the current key is accepted
}

// fakeKey is one API key the fake knows.
type fakeKey struct {
	id, name, role string
	revoked        bool
}

type fakeEvent struct {
	domain  string
	typ     string
	created time.Time
}

type fakeAgent struct {
	domain      string
	key         ed25519.PublicKey
	priv        ed25519.PrivateKey // only for an agent addAgent made
	selfManaged bool
	status      string
	state       string
	nonce       string
	expires     time.Time
	created     time.Time
	answered    bool
	rejected    bool
	reason      string
	lastTrans   time.Time
	issued      bool   // the ISSUANCE has been submitted
	entry       []byte // the accepted ISSUANCE bytes
	index       uint64 // where the log holds it
	seq         uint64 // entries in the agent's stream
	eventID     string // logical id of the stream's latest entry
}

func newFakeRegistry(t *testing.T, f *fakeRegistry) conformance.Target {
	t.Helper()
	if f == nil {
		f = &fakeRegistry{}
	}
	if f.zone == "" {
		f.zone = "agents.example.test"
	}
	f.agents = map[string]*fakeAgent{}
	f.adminKey = "fake-admin-key"
	f.keys = map[string]*fakeKey{f.adminKey: {id: "bootstrap", name: "bootstrap", role: "admin"}}
	var err error
	if _, f.entityKey, err = ed25519.GenerateKey(nil); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/agent", f.member(f.create))
	mux.HandleFunc("GET /api/v1/agent/{fqdn}/status", f.member(f.status))
	mux.HandleFunc("POST /api/v1/agent/{fqdn}/challenge", f.member(f.challenge))
	mux.HandleFunc("POST /api/v1/agent/{fqdn}/record", f.member(f.canonicalRecord))
	mux.HandleFunc("POST /api/v1/agent/{fqdn}/signature", f.member(f.signature))
	mux.HandleFunc("GET /.well-known/jwks.json", f.jwks)
	mux.HandleFunc("GET /.well-known/dnsid-ek.json", f.entityKeyDocument)
	mux.HandleFunc("GET /status/{fqdn}", f.statusDocument)
	mux.HandleFunc("POST /api/v1/agent/{fqdn}/reject", f.admin(f.reject))
	mux.HandleFunc("POST /api/v1/api-keys", f.admin(f.createKey))
	mux.HandleFunc("GET /api/v1/api-keys", f.admin(f.listKeys))
	mux.HandleFunc("DELETE /api/v1/api-keys/{id}", f.admin(f.revokeKey))
	mux.HandleFunc("GET /api/v1/agent/{fqdn}/events", f.member(f.listEvents))
	mux.HandleFunc("POST /api/v1/agent/{fqdn}/revoke", f.member(f.revoke))
	mux.HandleFunc("GET /api/v1/agent", f.member(f.list))
	mux.HandleFunc("POST /api/v1/agent/{fqdn}/retire", f.member(f.retire))
	mux.HandleFunc("POST /api/v1/agent/{fqdn}/cancel", f.member(f.cancel))
	if !f.noOIDC {
		mux.HandleFunc("GET /.well-known/openid-configuration", f.discovery)
	}
	mux.HandleFunc("GET /oidc/jwks.json", f.issuerJWKS)
	mux.HandleFunc("POST /oidc/token", f.token)
	mux.HandleFunc("POST /api/v1/agent/{fqdn}/tlog/issuance/prepare", f.member(f.prepareIssuance))
	mux.HandleFunc("POST /api/v1/agent/{fqdn}/tlog/events", f.member(f.submitEntry))
	mux.HandleFunc("POST /api/v1/agent/{fqdn}/tlog/key-rotation/prepare", f.member(f.prepareRotation))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	f.url = srv.URL
	f.log.install(t, f, mux)
	return conformance.Target{BaseURL: srv.URL, APIKey: f.adminKey, HTTPClient: srv.Client()}
}

// authenticate finds the key of the request, or nil.
func (f *fakeRegistry) authenticate(r *http.Request) *fakeKey {
	f.mu.Lock()
	defer f.mu.Unlock()
	key, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		if f.noAuth {
			return &fakeKey{id: "anyone", role: "admin"}
		}
		return nil
	}
	k := f.keys[key]
	if k == nil || (k.revoked && !f.keepRevoked) {
		return nil
	}
	if k.role == "member" && f.memberIsNobody {
		return nil
	}
	return k
}

// member guards a route any key may call.
func (f *fakeRegistry) member(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if f.authenticate(r) == nil {
			f.fail(w, http.StatusUnauthorized, "unauthenticated", "no key")
			return
		}
		next(w, r)
	}
}

// admin guards a route only an admin key may call.
func (f *fakeRegistry) admin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		k := f.authenticate(r)
		if k == nil {
			f.fail(w, http.StatusUnauthorized, "unauthenticated", "no key")
			return
		}
		if k.role != "admin" && !f.memberIsAdmin {
			f.fail(w, http.StatusForbidden, "forbidden", "admin only")
			return
		}
		next(w, r)
	}
}

func (f *fakeRegistry) reject(w http.ResponseWriter, r *http.Request) {
	a := f.lookup(w, r)
	if a == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	allowed := a.state == "PROVISIONING" || f.rejectAny || (f.rejectActive && a.state == "ACTIVE")
	if !allowed {
		f.fail(w, http.StatusConflict, "agent_not_provisioning", "not provisioning")
		return
	}
	if !f.rejectNoop {
		a.state, a.status, a.rejected, a.reason, a.lastTrans = "REVOKED", "REVOKED", true, "policyViolation", time.Now()
		if f.rejectReason != "" {
			a.reason = f.rejectReason
		}
	}
	status := http.StatusOK
	if f.rejectStatus != 0 {
		status = f.rejectStatus
	}
	reported := "REVOKED"
	if f.rejectAs != "" {
		reported = f.rejectAs
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"id": a.domain, "status": reported})
}

func (f *fakeRegistry) createKey(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
		Role string `json:"role"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || (req.Role != "admin" && req.Role != "member") {
		f.fail(w, http.StatusBadRequest, "invalid_request", "bad body")
		return
	}
	f.mu.Lock()
	n := len(f.keys)
	id := "key-" + strconv.Itoa(n)
	secret := "secret-" + strconv.Itoa(n)
	k := &fakeKey{id: id, name: req.Name, role: req.Role}
	f.keys[secret] = k
	f.mu.Unlock()
	resp := map[string]any{"id": id, "name": req.Name, "role": req.Role, "key": secret, "created_at": time.Now()}
	if f.keyRole != "" {
		resp["role"] = f.keyRole
	}
	if f.omitKey {
		delete(resp, "key")
	}
	status := http.StatusCreated
	if f.keyCreateStatus != 0 {
		status = f.keyCreateStatus
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(resp)
}

func (f *fakeRegistry) listKeys(w http.ResponseWriter, _ *http.Request) {
	f.mu.Lock()
	list := []map[string]any{}
	for secret, k := range f.keys {
		if k.revoked || f.listEmpty {
			continue
		}
		item := map[string]any{"id": k.id, "name": k.name, "role": k.role, "created_at": time.Now()}
		if f.listShowsKey {
			item["key"] = secret
		}
		list = append(list, item)
	}
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"api_keys": list})
}

func (f *fakeRegistry) revokeKey(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, k := range f.keys {
		if k.id != r.PathValue("id") {
			continue
		}
		if k.revoked && !f.revokeTwice {
			break
		}
		k.revoked = true
		if f.revokeStatus != 0 {
			w.WriteHeader(f.revokeStatus)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	f.fail(w, http.StatusNotFound, "api_key_not_found", "no such key")
}

func (f *fakeRegistry) fail(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "message": msg})
}

func (f *fakeRegistry) create(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name      string `json:"name"`
		Domain    string `json:"domain"`
		Managed   bool   `json:"managed"`
		PublicKey struct {
			Kty string `json:"kty"`
			Crv string `json:"crv"`
			X   string `json:"x"`
		} `json:"public_key"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		f.fail(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if !req.Managed && f.selfManagedOff {
		f.fail(w, http.StatusForbidden, "self_managed_disabled", "managed agents only")
		return
	}
	if !req.Managed && req.Domain == "" && !f.domainOptional {
		f.fail(w, http.StatusBadRequest, "invalid_request", "domain is required")
		return
	}
	x, err := base64.RawURLEncoding.DecodeString(req.PublicKey.X)
	if err != nil || req.PublicKey.Kty != "OKP" || req.PublicKey.Crv != "Ed25519" || len(x) != ed25519.PublicKeySize {
		f.fail(w, http.StatusBadRequest, "invalid_public_key", "want an Ed25519 JWK")
		return
	}
	name := req.Name
	if f.ignoreName {
		name = "someone-else"
	}
	domain := name + "." + f.zone
	if !req.Managed {
		name = req.Domain
		domain = strings.ToLower(req.Domain)
		if f.selfManagedRename || domain == "" {
			domain = "renamed." + f.zone
		}
	}
	now := time.Now()
	a := &fakeAgent{
		domain:      domain,
		key:         ed25519.PublicKey(x),
		selfManaged: !req.Managed,
		status:      "VERIFICATION",
		state:       "PROVISIONING",
		nonce:       base64.RawURLEncoding.EncodeToString([]byte(name + "-nonce-" + now.Format(time.RFC3339Nano))),
		expires:     now.Add(15 * time.Minute),
		created:     now,
		lastTrans:   now,
	}
	if f.expiredAt {
		a.expires = now.Add(-time.Minute)
	}
	if f.createState != "" {
		a.status = f.createState
	}
	f.mu.Lock()
	if _, exists := f.agents[a.domain]; exists {
		f.mu.Unlock()
		f.fail(w, http.StatusConflict, "agent_exists", "taken")
		return
	}
	f.agents[a.domain] = a
	f.record(a.domain, "REGISTRATION")
	f.mu.Unlock()

	resp := map[string]any{
		"id":                 a.domain,
		"domain":             a.domain,
		"domain_display":     a.domain,
		"name":               name,
		"status":             a.status,
		"status_url":         "http://" + r.Host + "/api/v1/agent/" + a.domain + "/status",
		"publication_config": f.publicationConfig(a),
	}
	if f.omitID {
		delete(resp, "id")
	}
	status := http.StatusCreated
	if f.createStatus != 0 {
		status = f.createStatus
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(resp)
}

func (f *fakeRegistry) lookup(w http.ResponseWriter, r *http.Request) *fakeAgent {
	f.mu.Lock()
	defer f.mu.Unlock()
	a := f.agents[strings.ToLower(r.PathValue("fqdn"))]
	if a == nil {
		status := http.StatusNotFound
		if f.unknownIs != 0 {
			status = f.unknownIs
		}
		if status == http.StatusOK {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"ghost","domain":"ghost","status":"READY","managed":"dnsid"}`))
			return nil
		}
		if status == http.StatusAccepted {
			w.WriteHeader(status)
			return nil
		}
		f.fail(w, status, "agent_not_found", "no such agent")
		return nil
	}
	return a
}

func (f *fakeRegistry) status(w http.ResponseWriter, r *http.Request) {
	a := f.lookup(w, r)
	if a == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	state := a.state
	if f.wrongState != "" && a.state == "PROVISIONING" {
		state = f.wrongState
	}
	if f.challengeState != "" && a.answered {
		state = f.challengeState
	}
	protocol := map[string]any{"state": state, "lastTransitionAt": a.lastTrans}
	if a.reason != "" && !f.omitReason {
		protocol["revocationReason"] = a.reason
	}
	managed := "dnsid"
	if a.selfManaged && !f.managedWrong {
		managed = "self"
	}
	resp := map[string]any{
		"id":                 a.domain,
		"domain":             a.domain,
		"domain_display":     a.domain,
		"environment":        "production",
		"status":             a.status,
		"status_url":         "http://" + r.Host + "/api/v1/agent/" + a.domain + "/status",
		"managed":            managed,
		"dns_published":      f.published(a),
		"protocolStatus":     protocol,
		"publication_config": f.publicationConfig(a),
		"created_at":         a.created,
		"updated_at":         a.lastTrans,
	}
	if (a.state == "PROVISIONING" || (a.rejected && f.rejectKeepsChallenge)) && !f.omitChallenge {
		resp["challenge"] = a.nonce
		resp["challenge_expires_at"] = a.expires
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (f *fakeRegistry) challenge(w http.ResponseWriter, r *http.Request) {
	a := f.lookup(w, r)
	if a == nil {
		return
	}
	var req struct {
		Nonce     string `json:"nonce"`
		Signature string `json:"signature"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		f.fail(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if (a.state != "PROVISIONING" || a.nonce == "") && !f.acceptReplay && !f.cancelKeeps {
		f.fail(w, http.StatusConflict, "agent_not_provisioning", "not provisioning")
		return
	}
	if req.Nonce == "" && !f.acceptNoNonce {
		f.fail(w, http.StatusBadRequest, "invalid_request", "nonce is required")
		return
	}
	if req.Nonce != a.nonce && !f.acceptNoNonce {
		f.fail(w, http.StatusBadRequest, "challenge_mismatch", "wrong nonce")
		return
	}
	sig, err := base64.RawURLEncoding.DecodeString(req.Signature)
	if !f.acceptAny && (err != nil || !ed25519.Verify(a.key, []byte(a.nonce), sig)) {
		f.fail(w, http.StatusBadRequest, "signature_invalid", "bad signature")
		return
	}
	if a.selfManaged && !f.noFetch {
		if code, msg := f.verifyHostedKey(r.Context(), a); code != "" {
			f.fail(w, http.StatusBadRequest, code, msg)
			return
		}
	}
	a.answered = true
	if !f.stayProvision {
		a.state, a.status, a.lastTrans = "ACTIVE", "READY", time.Now()
		if !f.noIssuance {
			f.record(a.domain, "ISSUANCE")
		}
	}
	w.WriteHeader(http.StatusAccepted)
}

// publicationConfig is what the fake says it publishes for the agent:
// the record's URLs, with the entity on the zone.
func (f *fakeRegistry) publicationConfig(a *fakeAgent) map[string]any {
	return map[string]any{
		"publish_profile": "dnsid-draft-01", "governance_id": f.zone,
		"ku_url": f.kuURL(a), "ek_url": f.ekURL(), "log_ref": f.logRef(a), "status_url": f.suURL(a),
	}
}

// ekURL is where the fake serves its entity key: on the zone, which is
// its gi, unless a defect moves it.
func (f *fakeRegistry) ekURL() string {
	if f.omitEkURL {
		return ""
	}
	host := f.zone
	if f.ekURLHost != "" {
		host = f.ekURLHost
	}
	return "https://" + host + "/.well-known/dnsid-ek.json"
}

func (f *fakeRegistry) suURL(a *fakeAgent) string {
	return "https://" + f.zone + "/status/" + a.domain
}

// logRef names the agent's stream in the fake's own log, which is served
// under its URL, unless a defect names another log.
func (f *fakeRegistry) logRef(a *fakeAgent) string {
	prefix := f.url + "/log"
	if f.logRefPrefix != "" {
		prefix = f.logRefPrefix
	}
	return "c2sp-tlog:testnet:" + prefix + "#" + streamID(a.domain)
}

// recordTags are the agent's record tags without v and sg, as the fake
// publishes them, with the defects applied.
func (f *fakeRegistry) recordTags(a *fakeAgent) map[string]string {
	ku := f.kuURL(a)
	if f.recordKuHost != "" {
		ku = "https://" + f.recordKuHost + "/.well-known/jwks.json"
	}
	tags := map[string]string{"gi": f.zone, "ek": f.ekURL(), "ku": ku, "lr": f.logRef(a), "su": f.suURL(a)}
	if f.recordDropTag != "" {
		delete(tags, f.recordDropTag)
	}
	return tags
}

// canonical is the draft-01 signing form: every tag, v included, sorted
// by name, joined with semicolons.
func canonical(tags map[string]string) string {
	names := make([]string, 0, len(tags)+1)
	for name := range tags {
		names = append(names, name)
	}
	names = append(names, "v")
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, name := range names {
		value := tags[name]
		if name == "v" {
			value = "dnsid-draft-01"
		}
		parts = append(parts, name+"="+value)
	}
	return strings.Join(parts, ";")
}

// wire is the TXT value: v first, the rest sorted.
func wire(tags map[string]string) string {
	names := make([]string, 0, len(tags))
	for name := range tags {
		names = append(names, name)
	}
	sort.Strings(names)
	parts := []string{"v=dnsid-draft-01"}
	for _, name := range names {
		parts = append(parts, name+"="+tags[name])
	}
	return strings.Join(parts, ";")
}

// canonicalRecord answers the record route: the agent's unsigned
// canonical content, targeted at the requested signing key.
func (f *fakeRegistry) canonicalRecord(w http.ResponseWriter, r *http.Request) {
	if f.recordUnknownIs != 0 {
		f.unknownIs = f.recordUnknownIs
	}
	a := f.lookup(w, r)
	if a == nil {
		return
	}
	var req struct {
		SigningKid string `json:"signingKid"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		f.fail(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	kid := req.SigningKid
	if f.recordKid != "" {
		kid = f.recordKid
	}
	tags := f.recordTags(a)
	content := canonical(tags)
	if f.recordUnsorted {
		content = wire(tags)
	}
	tags["v"] = "dnsid-draft-01"
	status := http.StatusOK
	if f.recordStatus != 0 {
		status = f.recordStatus
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"fqdn": a.domain, "canonicalContent": content, "signingKid": kid, "tags": tags})
}

func (f *fakeRegistry) signature(w http.ResponseWriter, r *http.Request) {
	a := f.lookup(w, r)
	if a == nil {
		return
	}
	var req struct {
		Signature string `json:"signature"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		f.fail(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	tags := f.recordTags(a)
	content := canonical(tags)
	key := f.entityKey
	if f.signOtherKey || (f.resignOtherKey && a.state == "ACTIVE") {
		_, key, _ = ed25519.GenerateKey(nil)
	}
	if req.Signature != "" && !f.acceptAnySig {
		sig, err := base64.RawURLEncoding.DecodeString(req.Signature)
		if err != nil || !ed25519.Verify(key.Public().(ed25519.PublicKey), []byte(content), sig) {
			f.fail(w, http.StatusBadRequest, "signature_invalid", "not the entity key's signature")
			return
		}
	}
	if f.signOtherContent {
		tags["cu"] = "https://" + a.domain + "/card"
		content = canonical(tags)
	}
	tags["sg"] = base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, []byte(content)))
	name := "_dnsid." + a.domain
	if f.signWrongName {
		name = a.domain
	}
	records := []map[string]any{{"name": name, "type": "TXT", "value": wire(tags), "ttl": 60}}
	if f.signNoRecords {
		records = nil
	}
	status := http.StatusOK
	if f.signStatus != 0 {
		status = f.signStatus
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"fqdn": a.domain, "status": a.status, "records": records})
}

// addAgent registers an agent directly, PROVISIONING with a key of its
// own, for a spec scenario that is handed a name rather than registering
// one. state and reason set the lifecycle state it reports.
func (f *fakeRegistry) addAgent(t *testing.T, name, state, reason string) *fakeAgent {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	a := &fakeAgent{domain: name + "." + f.zone, key: pub, priv: priv, status: "VERIFICATION", state: state, created: now, lastTrans: now}
	if state == "REVOKED" {
		a.rejected, a.reason = true, reason
	}
	f.mu.Lock()
	f.agents[a.domain] = a
	f.mu.Unlock()
	return a
}

// published is what the fake reports as dns_published: true while the
// agent is live, unless a defect says otherwise. The caller holds f.mu.
func (f *fakeRegistry) published(a *fakeAgent) bool {
	switch {
	case f.neverPublished:
		return false
	case a.state == "PROVISIONING":
		return true
	case a.state == "ACTIVE":
		return !f.unpublishedActive
	default:
		return false
	}
}

// records are the TXT values the nameserver answers for the agent, under
// f.mu.
func (f *fakeRegistry) records(a *fakeAgent) []string {
	if a == nil || f.unpublished {
		return nil
	}
	txt := f.signedRecordTXT(a)
	if f.twoRecords {
		return []string{txt, txt}
	}
	return []string{txt}
}

// signedRecordTXT is the TXT value the fake publishes for the agent.
func (f *fakeRegistry) signedRecordTXT(a *fakeAgent) string {
	tags := f.recordTags(a)
	key := f.entityKey
	switch {
	case f.signOtherKey:
		_, key, _ = ed25519.GenerateKey(nil)
	case f.ekIsKu && a.priv != nil:
		key = a.priv
	}
	tags["sg"] = base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, []byte(canonical(tags))))
	return wire(tags)
}

// statusDocument serves the su document on the zone, where the fake's
// records say it is, by Host.
func (f *fakeRegistry) statusDocument(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if !strings.EqualFold(host, f.zone) == !f.suWrongHost {
		http.NotFound(w, r)
		return
	}
	a := f.lookup(w, r)
	if a == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	doc := map[string]any{"state": a.state, "lastTransitionAt": a.lastTrans}
	if f.suState != "" {
		doc["state"] = f.suState
	}
	if f.suOmitTime {
		delete(doc, "lastTransitionAt")
	}
	if f.suFuture {
		doc["lastTransitionAt"] = time.Now().Add(time.Hour)
	}
	if a.state == "REVOKED" && !f.suOmitReason {
		doc["revocationReason"] = a.reason
	}
	ct := "application/json"
	if f.suContentType != "" {
		ct = f.suContentType
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "no-store")
	if f.suStatus != 0 {
		w.WriteHeader(f.suStatus)
	}
	if f.suBody != "" {
		_, _ = w.Write([]byte(f.suBody))
		return
	}
	_ = json.NewEncoder(w).Encode(doc)
}

// entityKeyDocument serves the ek document on the zone, the fake's
// entity, by Host, as a registry hosting the entity's name does.
func (f *fakeRegistry) entityKeyDocument(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if !strings.EqualFold(host, f.zone) {
		http.NotFound(w, r)
		return
	}
	if f.ekStatus != 0 {
		w.WriteHeader(f.ekStatus)
		return
	}
	pub := f.entityKey.Public().(ed25519.PublicKey)
	if f.ekOtherKey {
		pub, _, _ = ed25519.GenerateKey(nil)
	}
	if f.ekIsKu {
		f.mu.Lock()
		for _, a := range f.agents {
			pub = a.key
		}
		f.mu.Unlock()
	}
	key := map[string]any{"kty": "OKP", "crv": "Ed25519", "x": base64.RawURLEncoding.EncodeToString(pub), "use": "sig", "kid": ed25519Thumbprint(pub), "alg": "EdDSA"}
	if f.ekOmitKid {
		delete(key, "kid")
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{key}})
}

// kuURL is where the fake says the agent's JWKS is: on the agent's own
// name, as the draft requires, unless a defect says otherwise.
func (f *fakeRegistry) kuURL(a *fakeAgent) string {
	if f.omitKuURL {
		return ""
	}
	host := a.domain
	if f.kuURLHost != "" {
		host = f.kuURLHost
	}
	scheme := "https"
	if a.selfManaged && f.kuURLHTTP {
		scheme = "http"
	}
	return scheme + "://" + host + "/.well-known/jwks.json"
}

// verifyHostedKey fetches a self-managed agent's JWKS from its own name
// over HTTPS, dialled to the runner's host and trusting its CA, and checks
// it holds the key the agent registered. It returns the code and message
// of the refusal, or an empty code. The caller holds the mutex.
func (f *fakeRegistry) verifyHostedKey(ctx context.Context, a *fakeAgent) (code, msg string) {
	if f.neverFetches {
		return "operational_key_unreachable", "fetch disabled"
	}
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: f.hostCA, InsecureSkipVerify: f.skipTLSVerify, MinVersion: tls.VersionTLS12}, //nolint:gosec // a defect knob
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, f.hostAddr)
			},
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+a.domain+"/.well-known/jwks.json", nil)
	if err != nil {
		return "operational_key_unreachable", err.Error()
	}
	resp, err := client.Do(req)
	if err != nil {
		return "operational_key_unreachable", err.Error()
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK {
		return "operational_key_unreachable", "status " + resp.Status
	}
	var set struct {
		Keys []struct {
			X string `json:"x"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(body, &set); err != nil {
		return "operational_key_unreachable", "not a JWKS"
	}
	if f.acceptMismatch {
		return "", ""
	}
	for _, k := range set.Keys {
		if k.X == base64.RawURLEncoding.EncodeToString(a.key) {
			return "", ""
		}
	}
	if f.mismatchAsUnreachable {
		return "operational_key_unreachable", "the hosted JWKS does not hold the registered key"
	}
	return "operational_key_mismatch", "the hosted JWKS does not hold the registered key"
}

// jwks serves the operational key of the agent named by the request's
// Host, the way a registry hosting the agent's name does.
func (f *fakeRegistry) jwks(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	f.mu.Lock()
	f.jwksHosts = append(f.jwksHosts, r.Host)
	a := f.agents[strings.ToLower(host)]
	f.mu.Unlock()
	if a == nil || (a.selfManaged && !f.claimsSelfManaged) {
		http.NotFound(w, r)
		return
	}
	if (a.state == "REVOKED" && !f.noTombstone) || (a.state == "RETIRED" && f.retireTombstone) {
		w.Header().Set("Content-Type", "application/json")
		code := http.StatusGone
		if f.tombstoneCode != 0 {
			code = f.tombstoneCode
		}
		w.WriteHeader(code)
		body := `{"status":"revoked"}`
		if f.tombstoneBody != "" {
			body = f.tombstoneBody
		}
		_, _ = w.Write([]byte(body))
		return
	}
	if f.jwksStatus != 0 {
		w.WriteHeader(f.jwksStatus)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if f.jwksBody != "" {
		_, _ = w.Write([]byte(f.jwksBody))
		return
	}
	pub := a.key
	if f.jwksOtherKey {
		pub, _, _ = ed25519.GenerateKey(nil)
	}
	key := map[string]any{"kty": "OKP", "crv": "Ed25519", "x": base64.RawURLEncoding.EncodeToString(pub), "use": "sig", "kid": ed25519Thumbprint(pub), "alg": "EdDSA"}
	switch {
	case f.jwksKid == "-":
		delete(key, "kid")
	case f.jwksKid != "":
		key["kid"] = f.jwksKid
	}
	if f.jwksOmitAlg {
		delete(key, "alg")
	}
	keys := []any{key}
	for i := 1; i < f.jwksKeys; i++ {
		other, _, _ := ed25519.GenerateKey(nil)
		keys = append(keys, map[string]any{"kty": "OKP", "crv": "Ed25519", "x": base64.RawURLEncoding.EncodeToString(other), "kid": ed25519Thumbprint(other), "alg": "EdDSA"})
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
}

// streamID is the fake's stream id for an agent: derived from the name,
// since the fake keeps no state for it, and distinct per name.
func streamID(domain string) string {
	sum := sha256.Sum256([]byte("stream:" + domain))
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}

// ed25519Thumbprint is the RFC 7638 thumbprint of an Ed25519 public key.
func ed25519Thumbprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256([]byte(`{"crv":"Ed25519","kty":"OKP","x":"` + base64.RawURLEncoding.EncodeToString(pub) + `"}`))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// end revokes the agent with the draft's reason code and answers the
// lifecycle shape. The caller holds the mutex.
func (f *fakeRegistry) end(w http.ResponseWriter, a *fakeAgent, reason, status, note string) {
	a.state, a.status, a.reason, a.lastTrans = "REVOKED", "REVOKED", reason, time.Now()
	if f.revokeState != "" {
		a.state = f.revokeState
	}
	if !f.cancelKeeps {
		a.nonce = ""
	}
	if !f.noRevocation {
		f.record(a.domain, "REVOCATION")
	}
	f.logEnd(a, dnsidlog.LogEventRevocation, reason)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"id": a.domain, "status": status, "status_note": note})
}

func (f *fakeRegistry) revoke(w http.ResponseWriter, r *http.Request) {
	a := f.lookup(w, r)
	if a == nil {
		return
	}
	var req struct {
		AgentID string `json:"agent_id"`
		Reason  string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		f.fail(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	reason := map[string]string{"owner_request": "cessationOfOperation", "key_compromise": "keyCompromise"}[req.Reason]
	if reason == "" && !f.anyReason {
		f.fail(w, http.StatusBadRequest, "invalid_request", "unknown reason")
		return
	}
	if reason == "" {
		reason = "cessationOfOperation"
	}
	if req.Reason == "owner_request" && f.wrongReason != "" {
		reason = f.wrongReason
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	ended := (a.state == "REVOKED" && !f.agentRevokeTwice) || (a.state == "RETIRED" && !f.revokeRetired)
	if ended {
		f.fail(w, http.StatusConflict, "agent_"+strings.ToLower(a.state), "already ended")
		return
	}
	status := "REVOKED"
	if f.agentRevokeStatus != "" {
		status = f.agentRevokeStatus
	}
	f.end(w, a, reason, status, "revoked")
}

func (f *fakeRegistry) cancel(w http.ResponseWriter, r *http.Request) {
	a := f.lookup(w, r)
	if a == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	cancellable := a.state == "PROVISIONING" || f.cancelAny || (a.state == "RETIRED" && f.cancelRetired)
	if !cancellable {
		f.fail(w, http.StatusConflict, "agent_not_provisioning", "not cancellable")
		return
	}
	status := "REVOKED"
	if f.cancelStatus != "" {
		status = f.cancelStatus
	}
	f.end(w, a, "cessationOfOperation", status, "cancelled")
}

func (f *fakeRegistry) retire(w http.ResponseWriter, r *http.Request) {
	a := f.lookup(w, r)
	if a == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case a.state == "RETIRED" && f.retireOnce:
		f.fail(w, http.StatusConflict, "agent_retired", "already retired")
		return
	case a.state == "RETIRED":
		if f.retireMoves {
			a.lastTrans = time.Now()
		}
		if f.retireTwice {
			f.record(a.domain, "RETIREMENT")
		}
		if f.logEndTwice {
			f.logEnd(a, dnsidlog.LogEventRetirement, "")
		}
	case a.state == "ACTIVE" || f.retireAny:
		if !f.retireNoop {
			a.state, a.status, a.lastTrans = "RETIRED", "RETIRED", time.Now()
		}
		if !f.noRetirement {
			f.record(a.domain, "RETIREMENT")
		}
		f.logEnd(a, dnsidlog.LogEventRetirement, "")
	default:
		code := "agent_not_active"
		if a.state == "REVOKED" {
			code = "agent_revoked"
		}
		f.fail(w, http.StatusConflict, code, "not active")
		return
	}
	status := "RETIRED"
	if f.retireStatus != "" {
		status = f.retireStatus
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"id": a.domain, "status": status})
}

func (f *fakeRegistry) list(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || (n < 1 && !f.acceptLimit0) {
			f.fail(w, http.StatusBadRequest, "invalid_request", "limit must be at least 1")
			return
		}
		limit = max(n, 1)
	}
	if f.listNoLimit {
		limit = len(f.agents) + 1
	}
	after := r.URL.Query().Get("cursor")
	if f.listRepeats {
		after = ""
	}
	domains := make([]string, 0, len(f.agents))
	var newest *fakeAgent
	for d, a := range f.agents {
		if newest == nil || a.created.After(newest.created) {
			newest = a
		}
		domains = append(domains, d)
	}
	sort.Strings(domains)
	items := []map[string]any{}
	resp := map[string]any{"agents": items}
	for _, d := range domains {
		if d <= after || (f.listHides && f.agents[d] == newest) {
			continue
		}
		if len(items) == limit {
			if !f.listNoCursor {
				resp["next_cursor"] = items[len(items)-1]["domain"]
			}
			break
		}
		a := f.agents[d]
		items = append(items, map[string]any{"id": a.domain, "domain": a.domain, "domain_display": a.domain, "environment": "production", "status": a.status, "created_at": a.created, "updated_at": a.lastTrans})
	}
	resp["agents"] = items
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// record appends an event. The caller holds the mutex.
func (f *fakeRegistry) record(domain, typ string) {
	if f.noEvents {
		return
	}
	f.events = append(f.events, fakeEvent{domain: domain, typ: typ, created: time.Now()})
}

// page parses limit and cursor the way the server does: limit defaults to
// 50 and must be at least 1 when given; the cursor is the id of the last
// event of the previous page.
func (f *fakeRegistry) page(w http.ResponseWriter, r *http.Request) (limit, before int, ok bool) {
	limit = 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || (n < 1 && !f.acceptLimit0) {
			f.fail(w, http.StatusBadRequest, "invalid_request", "limit must be at least 1")
			return 0, 0, false
		}
		limit = max(n, 1)
	}
	if raw := r.URL.Query().Get("cursor"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			if !f.acceptCursor {
				f.fail(w, http.StatusBadRequest, "invalid_cursor", "unknown cursor")
				return 0, 0, false
			}
			n = len(f.events) + 1
		}
		before = n
	}
	return limit, before, true
}

func (f *fakeRegistry) listEvents(w http.ResponseWriter, r *http.Request) {
	a := f.lookup(w, r)
	if a == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	limit, before, ok := f.page(w, r)
	if !ok {
		return
	}
	if before == 0 || before > len(f.events) {
		before = len(f.events) + 1
	}
	var events []map[string]any
	nextCursor := ""
	render := func(i int) map[string]any {
		return map[string]any{"id": strconv.Itoa(i + 1), "agent_id": a.domain, "event_type": f.events[i].typ, "created_at": f.events[i].created, "details": map[string]any{}}
	}
	for i := before - 2; i >= 0; i-- {
		if f.events[i].domain != a.domain {
			continue
		}
		if len(events) == limit {
			nextCursor = strconv.Itoa(i + 2)
			break
		}
		events = append(events, render(i))
	}
	if f.oldestFirst {
		for i, j := 0, len(events)-1; i < j; i, j = i+1, j-1 {
			events[i], events[j] = events[j], events[i]
		}
	}
	resp := map[string]any{"events": events}
	if events == nil {
		resp["events"] = []any{}
	}
	switch {
	case f.stuckCursor && nextCursor != "":
		resp["next_cursor"] = strconv.Itoa(len(f.events) + 1)
	case f.alwaysCursor && nextCursor == "":
		resp["next_cursor"] = "1"
	case nextCursor != "":
		resp["next_cursor"] = nextCursor
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// runScenario runs the core suite against target and returns the result of
// the scenario with the ID.
func runScenario(t *testing.T, target conformance.Target, id string) conformance.Result {
	t.Helper()
	return runSuite(t, target, conformance.SuiteCore, id)
}

// runSuite runs one suite against target and returns the result of the
// scenario with the ID.
func runSuite(t *testing.T, target conformance.Target, suite conformance.Suite, id string) conformance.Result {
	t.Helper()
	r, err := conformance.Run(t.Context(), conformance.Options{
		Target:    target,
		Suites:    []conformance.Suite{suite},
		Scenarios: scenarios.All(),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, sc := range r.Suites[0].Scenarios {
		if sc.ID == id {
			return sc
		}
	}
	t.Fatalf("%s not in report", id)
	return conformance.Result{}
}

// runOnly runs the one scenario with the ID against target, with no other
// scenario touching the target first, and returns its result.
func runOnly(t *testing.T, target conformance.Target, id string) conformance.Result {
	t.Helper()
	r, err := conformance.Run(t.Context(), conformance.Options{
		Target:    target,
		Suites:    []conformance.Suite{conformance.SuiteCore, conformance.SuiteLifecycle},
		Scenarios: only(scenarios.All(), id),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, suite := range r.Suites {
		for _, sc := range suite.Scenarios {
			if sc.ID == id {
				return sc
			}
		}
	}
	t.Fatalf("%s not in report", id)
	return conformance.Result{}
}

// failedStep returns the name of the step that ended the scenario.
func failedStep(res conformance.Result) string {
	for _, st := range res.Steps {
		if st.Status != conformance.Pass {
			return st.Name
		}
	}
	return ""
}

// stubTarget serves mux as a target.
func stubTarget(t *testing.T, mux http.Handler) conformance.Target {
	t.Helper()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return conformance.Target{BaseURL: srv.URL, HTTPClient: srv.Client()}
}

// closedTarget is a target nothing listens on.
func closedTarget(t *testing.T) conformance.Target {
	t.Helper()
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	return conformance.Target{BaseURL: url}
}
