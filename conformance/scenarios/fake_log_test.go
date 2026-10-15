package scenarios_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"golang.org/x/mod/sumdb/note"
)

// fakeLog is the fake registry's transparency log: entries appended in
// order, served as a C2SP tiled log under /log on the registry's own
// URL. The checkpoint is signed by a fresh note key, and the policy names
// that key. It is the stub log of log_test.go with an append.
type fakeLog struct {
	origin  string
	signer  note.Signer
	entries [][]byte
}

// install signs under the origin derived from the registry's URL and
// mounts the read surface on the mux. The caller holds no lock; the
// handlers lock the registry.
func (l *fakeLog) install(t *testing.T, f *fakeRegistry, mux *http.ServeMux) {
	t.Helper()
	l.origin = strings.TrimPrefix(f.url, "http://") + "/log"
	skey, vkey, err := note.GenerateKey(rand.Reader, l.origin)
	if err != nil {
		t.Fatal(err)
	}
	if l.signer, err = note.NewSigner(skey); err != nil {
		t.Fatal(err)
	}
	mux.HandleFunc("GET /log/checkpoint", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write(l.checkpoint(t))
	})
	mux.HandleFunc("GET /log/dnsid-policy", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("log " + vkey + "\nquorum none\n"))
	})
	mux.HandleFunc("GET /log/tile/{rest...}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		b, ok := l.tiles()["tile/"+r.PathValue("rest")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(b)
	})
}

// append adds an entry and returns its index. The caller holds f.mu.
func (l *fakeLog) append(entry []byte) uint64 {
	l.entries = append(l.entries, bytes.Clone(entry))
	return uint64(len(l.entries) - 1)
}

func (l *fakeLog) tiles() map[string][]byte {
	tiles := map[string][]byte{}
	for index := 0; index*256 < len(l.entries); index++ {
		chunk := l.entries[index*256 : min((index+1)*256, len(l.entries))]
		var hashes, bundle []byte
		for _, e := range chunk {
			hashes = append(hashes, testLeafHash(e)...)
			bundle = binary.BigEndian.AppendUint16(bundle, uint16(len(e)))
			bundle = append(bundle, e...)
		}
		p := fmt.Sprintf("%03d", index)
		if len(chunk) < 256 {
			p += fmt.Sprintf(".p/%d", len(chunk))
		}
		tiles["tile/0/"+p] = hashes
		tiles["tile/entries/"+p] = bundle
	}
	return tiles
}

func (l *fakeLog) checkpoint(t *testing.T) []byte {
	t.Helper()
	text := fmt.Sprintf("%s\n%d\n%s\n", l.origin, len(l.entries), base64.StdEncoding.EncodeToString(testMerkleRoot(l.entries)))
	cp, err := note.Sign(&note.Note{Text: text}, l.signer)
	if err != nil {
		t.Fatal(err)
	}
	return cp
}

// ed25519JWKKey is a public Ed25519 key as a log entry carries it: with
// the thumbprint as kid and EdDSA as alg.
func ed25519JWKKey(pub ed25519.PublicKey) (jwk.Key, error) {
	key, err := jwk.Import(pub)
	if err != nil {
		return nil, err
	}
	if err := key.Set(jwk.KeyIDKey, ed25519Thumbprint(pub)); err != nil {
		return nil, err
	}
	if err := key.Set(jwk.AlgorithmKey, jwa.EdDSA()); err != nil {
		return nil, err
	}
	return key, nil
}

// tlogClient is dnsid-go's client bound to the agent's stream as the
// fake names it.
func (f *fakeRegistry) tlogClient(a *fakeAgent) *c2sptlog.Client {
	client, err := c2sptlog.New(f.logRef(a))
	if err != nil {
		panic(err)
	}
	return client
}

// issuanceEvent is the agent's ISSUANCE as the fake prepares it, unsigned,
// with the defects applied.
func (f *fakeRegistry) issuanceEvent(a *fakeAgent) (dnsidlog.LogEvent, error) {
	entity, err := ed25519JWKKey(f.entityKey.Public().(ed25519.PublicKey))
	if err != nil {
		return dnsidlog.LogEvent{}, err
	}
	pub := a.key
	if f.prepareOtherKu {
		pub, _, _ = ed25519.GenerateKey(nil)
	}
	operational, err := ed25519JWKKey(pub)
	if err != nil {
		return dnsidlog.LogEvent{}, err
	}
	domain, gi := a.domain, f.zone
	if f.prepareForOther != "" {
		domain = f.prepareForOther
	}
	if f.prepareGI != "" {
		gi = f.prepareGI
	}
	return dnsidlog.LogEvent{
		Type: dnsidlog.LogEventIssuance, Domain: domain, Timestamp: time.Now().Truncate(time.Second), GovernanceID: gi,
		InitialEntityPublicKey: entity, InitialOperationalPublicKey: operational,
	}, nil
}

// prepareIssuanceEntry builds the agent's ISSUANCE with the entity
// signature in place, as the prepare route answers it. The caller holds
// f.mu.
func (f *fakeRegistry) prepareIssuanceEntry(a *fakeAgent) ([]byte, error) {
	client := f.tlogClient(a)
	event, err := f.issuanceEvent(a)
	if err != nil {
		return nil, err
	}
	signed, err := client.Canonical(event)
	if err != nil {
		return nil, err
	}
	if !f.prepareNoEntitySig {
		event.InitialEntityKid = ed25519Thumbprint(f.entityKey.Public().(ed25519.PublicKey))
		event.InitialEntitySignature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(f.entityKey, signed))
	}
	if f.prepareWithOpSig {
		event.InitialOperationalKid = ed25519Thumbprint(a.key)
		event.InitialOperationalSignature = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 64))
	}
	prepared, err := client.PrepareEvent(event)
	if err != nil {
		return nil, err
	}
	return prepared.Bytes()
}

// prepareIssuance is POST .../tlog/issuance/prepare.
func (f *fakeRegistry) prepareIssuance(w http.ResponseWriter, r *http.Request) {
	a := f.lookup(w, r)
	if a == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if a.state != "ACTIVE" && !f.tlogAnyState {
		f.fail(w, http.StatusConflict, "agent_not_active", "not active")
		return
	}
	if a.issued && !f.issueTwice {
		f.fail(w, http.StatusConflict, "log_entry_conflict", "already issued")
		return
	}
	entry, err := f.prepareIssuanceEntry(a)
	if err != nil {
		f.fail(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	lr := f.logRef(a)
	if f.prepareOtherLR {
		lr = strings.TrimSuffix(lr, "x") + "x"
	}
	w.Header().Set("DNSID-Log-Reference", lr)
	w.Header().Set("Content-Type", "application/json")
	if f.prepareStatus != 0 {
		w.WriteHeader(f.prepareStatus)
	}
	_, _ = w.Write(entry)
}

// submitEntry is POST .../tlog/events.
func (f *fakeRegistry) submitEntry(w http.ResponseWriter, r *http.Request) {
	a := f.lookup(w, r)
	if a == nil {
		return
	}
	entry, err := io.ReadAll(r.Body)
	if err != nil {
		f.fail(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if a.state != "ACTIVE" && !f.tlogAnyState {
		f.fail(w, http.StatusConflict, "agent_not_active", "not active")
		return
	}
	if a.issued && bytes.Equal(entry, a.entry) {
		if f.resubmitRefused {
			f.fail(w, http.StatusConflict, "log_entry_conflict", "already submitted")
			return
		}
		if f.resubmitNewIndex {
			a.index = f.log.append(entry)
		}
		f.writeSubmission(w, a, entry)
		return
	}
	var typ struct {
		Type string `json:"type"`
	}
	_ = json.Unmarshal(entry, &typ)
	if typ.Type == "KEY_ROTATION" {
		if !f.acceptRotation(w, a, entry) {
			return
		}
		f.writeSubmission(w, a, entry)
		return
	}
	if !f.acceptTampered {
		client := f.tlogClient(a)
		prepared, err := client.ParsePreparedEvent(entry)
		if err != nil {
			f.fail(w, http.StatusBadRequest, "log_entry_invalid", err.Error())
			return
		}
		if _, err := client.PreparedEntryBytes(r.Context(), prepared); err != nil {
			f.fail(w, http.StatusBadRequest, "signature_invalid", err.Error())
			return
		}
		if a.issued {
			f.fail(w, http.StatusConflict, "log_entry_conflict", "already issued")
			return
		}
	}
	f.appendFor(a, entry)
	f.writeSubmission(w, a, entry)
}

// appendFor records the entry as the agent's, in the log unless a defect
// drops it. The caller holds f.mu.
func (f *fakeRegistry) appendFor(a *fakeAgent, entry []byte) {
	a.entry, a.issued = bytes.Clone(entry), true
	switch {
	case f.logDropsEntry:
		a.index = uint64(len(f.log.entries))
	case f.logOtherBytes:
		a.index = f.log.append([]byte(`{"other":true}`))
	default:
		a.index = f.log.append(entry)
	}
	a.advance(entry)
}

func (f *fakeRegistry) writeSubmission(w http.ResponseWriter, a *fakeAgent, entry []byte) {
	sum := sha256.Sum256(entry)
	index := a.index
	result := map[string]any{
		"state": "accepted", "entry_hash": hex.EncodeToString(sum[:]), "index": index,
		"key_id": ed25519Thumbprint(a.key), "lr": f.logRef(a) + "@" + fmt.Sprint(index),
	}
	switch {
	case f.submitState != "":
		result["state"] = f.submitState
	case f.submitWrongHash:
		result["entry_hash"] = hex.EncodeToString(bytes.Repeat([]byte{7}, 32))
	case f.submitOmitIndex:
		delete(result, "index")
	case f.submitWrongLR:
		result["lr"] = f.logRef(a) + "@" + fmt.Sprint(index+1)
	case f.submitWrongKeyID:
		result["key_id"] = "someone-else"
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}

// issue logs the ISSUANCE of an agent addAgent made, countersigned with
// the key addAgent kept, so a spec scenario finds it in the log.
func (f *fakeRegistry) issue(t *testing.T, a *fakeAgent) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	prepared, err := f.prepareIssuanceEntry(a)
	if err != nil {
		t.Fatal(err)
	}
	var envelope map[string]any
	if err := json.Unmarshal(prepared, &envelope); err != nil {
		t.Fatal(err)
	}
	client := f.tlogClient(a)
	pe, err := client.ParsePreparedEvent(prepared)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(a.priv, pe.SignedBytes())
	if f.issueBadSig {
		sig[0] ^= 1
	}
	sigs := envelope["sigs"].(map[string]any)
	sigs["op"] = map[string]any{"kid": ed25519Thumbprint(a.key), "sig": base64.RawURLEncoding.EncodeToString(sig)}
	if f.issueAs != "" {
		envelope["type"] = f.issueAs
	}
	entry, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	// The standard encoder sorts map keys, which for these ASCII members
	// is the JCS order dnsid-go requires of a stored entry.
	f.appendFor(a, entry)
}

// fakeStateHash is the prev_state_hash of an entry after the agent's
// ISSUANCE, as dnsid-go computes it: SHA-256 over a domain prefix and the
// JCS form of the lifecycle state, here the ACTIVE agent with its key.
func fakeStateHash(fqdn, entityThumb, operationalThumb string) string {
	state, _ := json.Marshal(map[string]string{"entity_thumb": entityThumb, "fqdn": fqdn, "operational_thumb": operationalThumb, "status": "ACTIVE"})
	h := sha256.New()
	h.Write([]byte("dnsid-c2sp-state-v1"))
	h.Write(state)
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

// advance records an appended entry as the stream's latest. The caller
// holds f.mu.
func (a *fakeAgent) advance(entry []byte) {
	a.seq++
	if signed, err := c2sptlog.CanonicalFromEntry(entry); err == nil {
		a.eventID = c2sptlog.EventID(signed)
	}
}

// logEnd appends the registry-signed entry of a revocation or retirement
// to the agent's stream, chained to its ISSUANCE, with the defects
// applied. The caller holds f.mu. An agent with no ISSUANCE gets none.
func (f *fakeRegistry) logEnd(a *fakeAgent, typ dnsidlog.LogEventType, reason string) {
	if !a.issued || f.noLogEnd {
		return
	}
	if f.logWrongReason && typ == dnsidlog.LogEventRevocation {
		reason = "superseded"
	}
	entityPub := f.entityKey.Public().(ed25519.PublicKey)
	chain := c2sptlog.Chain{
		Sequence:          a.seq,
		PreviousEventID:   a.eventID,
		PreviousStateHash: fakeStateHash(a.domain, ed25519Thumbprint(entityPub), ed25519Thumbprint(a.key)),
	}
	if f.logBadChain {
		chain.PreviousEventID = c2sptlog.EventID([]byte("elsewhere"))
	}
	client := f.tlogClient(a)
	event := dnsidlog.LogEvent{Type: typ, Domain: a.domain, Timestamp: time.Now().Truncate(time.Second), Reason: reason}
	signed, err := client.CanonicalWithChain(event, chain)
	if err != nil {
		panic(err)
	}
	sig := ed25519.Sign(f.entityKey, signed)
	if f.logBadSig {
		sig[0] ^= 1
	}
	if !f.logUnsigned {
		event.InitialEntityKid = ed25519Thumbprint(entityPub)
		event.InitialEntitySignature = base64.RawURLEncoding.EncodeToString(sig)
	}
	var entry []byte
	if f.logUnsigned {
		// dnsid-go refuses to encode an entry with no signature, so the
		// defect is written by hand: the signed bytes as they are.
		entry = signed
	} else if entry, err = client.EntryBytesWithChain(event, chain); err != nil {
		panic(err)
	}
	f.log.append(entry)
	a.advance(entry)
}

// prepareRotation is POST .../tlog/key-rotation/prepare.
func (f *fakeRegistry) prepareRotation(w http.ResponseWriter, r *http.Request) {
	a := f.lookup(w, r)
	if a == nil {
		return
	}
	var req struct {
		PreviousKeyID string `json:"previous_key_id"`
		PublicKey     struct {
			Kty string `json:"kty"`
			Crv string `json:"crv"`
			X   string `json:"x"`
		} `json:"public_key"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		f.fail(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.tlogAnyState && (a.state != "ACTIVE" || !a.issued) {
		// Nothing to chain to; the defect is that the request is accepted
		// at all.
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
		return
	}
	switch {
	case a.state != "ACTIVE":
		f.fail(w, http.StatusConflict, "agent_not_active", "not active")
		return
	case !a.issued:
		f.fail(w, http.StatusConflict, "log_entry_conflict", "no issuance")
		return
	case req.PreviousKeyID != ed25519Thumbprint(a.key) && !f.rotateAnyPrevious:
		f.fail(w, http.StatusConflict, "previous_key_mismatch", "not the current key")
		return
	}
	x, err := base64.RawURLEncoding.DecodeString(req.PublicKey.X)
	if err != nil || req.PublicKey.Kty != "OKP" || req.PublicKey.Crv != "Ed25519" || len(x) != ed25519.PublicKeySize {
		f.fail(w, http.StatusBadRequest, "invalid_public_key", "want an Ed25519 JWK")
		return
	}
	newPub := ed25519.PublicKey(x)
	if bytes.Equal(newPub, a.key) && !f.rotateSameKey {
		f.fail(w, http.StatusBadRequest, "invalid_public_key", "the current key")
		return
	}
	if f.rotateOtherKey {
		newPub, _, _ = ed25519.GenerateKey(nil)
	}
	newKey, err := ed25519JWKKey(newPub)
	if err != nil {
		panic(err)
	}
	prevThumb := ed25519Thumbprint(a.key)
	if f.rotatePrevThumb {
		prevThumb = ed25519Thumbprint(newPub)
	}
	chain := c2sptlog.Chain{
		Sequence:          a.seq,
		PreviousEventID:   a.eventID,
		PreviousStateHash: fakeStateHash(a.domain, ed25519Thumbprint(f.entityKey.Public().(ed25519.PublicKey)), ed25519Thumbprint(a.key)),
	}
	if f.logBadChain {
		chain.PreviousEventID = c2sptlog.EventID([]byte("elsewhere"))
	}
	event := dnsidlog.LogEvent{
		Type: dnsidlog.LogEventKeyRotation, Domain: a.domain, Timestamp: time.Now().Truncate(time.Second),
		PreviousOperationalThumbprint: prevThumb, NewOperationalThumbprint: ed25519Thumbprint(newPub), NewOperationalPublicKey: newKey,
	}
	prepared, err := f.tlogClient(a).PrepareEventWithChain(event, chain)
	if err != nil {
		f.fail(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	entry, err := prepared.Bytes()
	if err != nil {
		panic(err)
	}
	w.Header().Set("DNSID-Log-Reference", f.logRef(a))
	w.Header().Set("Content-Type", "application/json")
	if f.rotateStatus != 0 {
		w.WriteHeader(f.rotateStatus)
	}
	_, _ = w.Write(entry)
}

// acceptRotation verifies a signed KEY_ROTATION the way the server does,
// with the keys it knows, and applies it: the new key becomes the one the
// JWKS serves, the rotation is recorded and logged. The caller holds f.mu.
func (f *fakeRegistry) acceptRotation(w http.ResponseWriter, a *fakeAgent, entry []byte) bool {
	event, err := c2sptlog.LogEventFromEntry(entry)
	if err != nil {
		f.fail(w, http.StatusBadRequest, "log_entry_invalid", err.Error())
		return false
	}
	signed, err := c2sptlog.CanonicalFromEntry(entry)
	if err != nil {
		f.fail(w, http.StatusBadRequest, "log_entry_invalid", err.Error())
		return false
	}
	var newPub ed25519.PublicKey
	if err := jwk.Export(event.NewOperationalPublicKey, &newPub); err != nil {
		f.fail(w, http.StatusBadRequest, "invalid_public_key", err.Error())
		return false
	}
	prevSig, _ := base64.RawURLEncoding.DecodeString(event.PreviousOperationalSignature)
	newSig, _ := base64.RawURLEncoding.DecodeString(event.NewOperationalSignature)
	if event.PreviousOperationalKid != ed25519Thumbprint(a.key) || !ed25519.Verify(a.key, signed, prevSig) || !ed25519.Verify(newPub, signed, newSig) {
		f.fail(w, http.StatusBadRequest, "signature_invalid", "bad signature")
		return false
	}
	a.key = newPub
	if !f.noRotationEvent {
		f.record(a.domain, "KEY_ROTATION")
	}
	a.entry = bytes.Clone(entry)
	if f.noLogRotation {
		a.index = uint64(len(f.log.entries))
	} else {
		a.index = f.log.append(entry)
	}
	a.advance(entry)
	return true
}
