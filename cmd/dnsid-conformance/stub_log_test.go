package main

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

// The stub's transparency log and write surface: a tiled log served
// under /log, signed by a fresh note key, and the issuance prepare and
// submit routes, verified with dnsid-go, the way dnsid-server answers
// them. Enough for the spec hand-over and the lifecycle scenarios.

// installLog signs under the origin derived from the stub's URL and
// mounts the read surface.
func (s *stubAgents) installLog(t *testing.T, mux *http.ServeMux) {
	t.Helper()
	s.logOrigin = strings.TrimPrefix(s.url, "http://") + "/log"
	skey, vkey, err := note.GenerateKey(rand.Reader, s.logOrigin)
	if err != nil {
		t.Fatal(err)
	}
	if s.logSigner, err = note.NewSigner(skey); err != nil {
		t.Fatal(err)
	}
	s.logVKey = vkey
	mux.HandleFunc("GET /log/checkpoint", func(w http.ResponseWriter, _ *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		text := fmt.Sprintf("%s\n%d\n%s\n", s.logOrigin, len(s.log), base64.StdEncoding.EncodeToString(stubMerkleRoot(s.log)))
		cp, err := note.Sign(&note.Note{Text: text}, s.logSigner)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write(cp)
	})
	mux.HandleFunc("GET /log/dnsid-policy", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("log " + s.logVKey + "\nquorum none\n"))
	})
	mux.HandleFunc("GET /log/tile/{rest...}", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		b, ok := s.logTiles()["tile/"+r.PathValue("rest")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(b)
	})
}

// logTiles lays the entries out as level-0 tiles and entry bundles. The
// caller holds s.mu.
func (s *stubAgents) logTiles() map[string][]byte {
	tiles := map[string][]byte{}
	for index := 0; index*256 < len(s.log); index++ {
		chunk := s.log[index*256 : min((index+1)*256, len(s.log))]
		var hashes, bundle []byte
		for _, e := range chunk {
			hashes = append(hashes, stubLeafHash(e)...)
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

func stubLeafHash(e []byte) []byte {
	sum := sha256.Sum256(append([]byte{0}, e...))
	return sum[:]
}

func stubMerkleRoot(entries [][]byte) []byte {
	n := len(entries)
	if n == 0 {
		sum := sha256.Sum256(nil)
		return sum[:]
	}
	if n == 1 {
		return stubLeafHash(entries[0])
	}
	k := 1
	for k < n {
		k <<= 1
	}
	k >>= 1
	sum := sha256.Sum256(append(append([]byte{1}, stubMerkleRoot(entries[:k])...), stubMerkleRoot(entries[k:])...))
	return sum[:]
}

// stubJWKKey is a public Ed25519 key as a log entry carries it.
func stubJWKKey(pub ed25519.PublicKey) (jwk.Key, error) {
	key, err := jwk.Import(pub)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(`{"crv":"Ed25519","kty":"OKP","x":"` + base64.RawURLEncoding.EncodeToString(pub) + `"}`))
	if err := key.Set(jwk.KeyIDKey, base64.RawURLEncoding.EncodeToString(sum[:])); err != nil {
		return nil, err
	}
	if err := key.Set(jwk.AlgorithmKey, jwa.EdDSA()); err != nil {
		return nil, err
	}
	return key, nil
}

func (s *stubAgents) tlogClient(domain string) (*c2sptlog.Client, error) {
	return c2sptlog.New(s.logRef(domain))
}

// prepareIssuance answers the agent's ISSUANCE with the entity signature
// in place, for an agent that has answered its challenge and has no
// entry yet.
func (s *stubAgents) prepareIssuance(w http.ResponseWriter, r *http.Request) {
	domain, status, ok := s.lookup(w, r)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	s.mu.Lock()
	defer s.mu.Unlock()
	_, issued := s.issued[domain]
	switch {
	case status != "READY":
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":"agent_not_active","message":"not active"}`))
		return
	case issued:
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":"log_entry_conflict","message":"already issued"}`))
		return
	}
	entity, err := stubJWKKey(s.entityKey.Public().(ed25519.PublicKey))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	operational, err := stubJWKKey(s.keys[domain])
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	client, err := s.tlogClient(domain)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	event := dnsidlog.LogEvent{
		Type: dnsidlog.LogEventIssuance, Domain: domain, Timestamp: time.Now().Truncate(time.Second), GovernanceID: stubZone,
		InitialEntityPublicKey: entity, InitialOperationalPublicKey: operational,
	}
	signed, err := client.Canonical(event)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	event.InitialEntityKid, _ = entity.KeyID()
	event.InitialEntitySignature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.entityKey, signed))
	prepared, err := client.PrepareEvent(event)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	entry, err := prepared.Bytes()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("DNSID-Log-Reference", s.logRef(domain))
	_, _ = w.Write(entry)
}

// submitEntry verifies a countersigned ISSUANCE with dnsid-go and appends
// it; the same bytes again are accepted at the same index.
func (s *stubAgents) submitEntry(w http.ResponseWriter, r *http.Request) {
	domain, status, ok := s.lookup(w, r)
	if !ok {
		return
	}
	entry, _ := io.ReadAll(r.Body)
	w.Header().Set("Content-Type", "application/json")
	s.mu.Lock()
	defer s.mu.Unlock()
	if status != "READY" {
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":"agent_not_active","message":"not active"}`))
		return
	}
	accepted, issued := s.issued[domain]
	if !issued || !bytes.Equal(accepted.entry, entry) {
		client, err := s.tlogClient(domain)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		prepared, err := client.ParsePreparedEvent(entry)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"log_entry_invalid","message":"not a lifecycle entry"}`))
			return
		}
		if _, err := client.PreparedEntryBytes(r.Context(), prepared); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"signature_invalid","message":"bad signature"}`))
			return
		}
		if issued {
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"error":"log_entry_conflict","message":"already issued"}`))
			return
		}
		s.log = append(s.log, bytes.Clone(entry))
		accepted = stubEntry{entry: bytes.Clone(entry), index: uint64(len(s.log) - 1)}
		s.issued[domain] = accepted
	}
	sum := sha256.Sum256(entry)
	kid, _ := func() (string, bool) {
		key, err := stubJWKKey(s.keys[domain])
		if err != nil {
			return "", false
		}
		return key.KeyID()
	}()
	_ = json.NewEncoder(w).Encode(map[string]any{
		"state": "accepted", "entry_hash": hex.EncodeToString(sum[:]), "index": accepted.index,
		"key_id": kid, "lr": s.logRef(domain) + "@" + fmt.Sprint(accepted.index),
	})
}

// logRevocation appends the stub's entity-signed REVOCATION entry, chained
// to the agent's ISSUANCE, for an agent that has one. The caller holds
// s.mu.
func (s *stubAgents) logRevocation(domain, reason string) {
	accepted, ok := s.issued[domain]
	if !ok {
		return
	}
	entityPub := s.entityKey.Public().(ed25519.PublicKey)
	entity, err := stubJWKKey(entityPub)
	if err != nil {
		panic(err)
	}
	operational, err := stubJWKKey(s.keys[domain])
	if err != nil {
		panic(err)
	}
	entityKid, _ := entity.KeyID()
	operationalKid, _ := operational.KeyID()
	signedIssuance, err := c2sptlog.CanonicalFromEntry(accepted.entry)
	if err != nil {
		panic(err)
	}
	state, _ := json.Marshal(map[string]string{"entity_thumb": entityKid, "fqdn": domain, "operational_thumb": operationalKid, "status": "ACTIVE"})
	h := sha256.New()
	h.Write([]byte("dnsid-c2sp-state-v1"))
	h.Write(state)
	chain := c2sptlog.Chain{Sequence: 1, PreviousEventID: c2sptlog.EventID(signedIssuance), PreviousStateHash: base64.RawURLEncoding.EncodeToString(h.Sum(nil))}
	client, err := s.tlogClient(domain)
	if err != nil {
		panic(err)
	}
	event := dnsidlog.LogEvent{Type: dnsidlog.LogEventRevocation, Domain: domain, Timestamp: time.Now().Truncate(time.Second), Reason: reason}
	signed, err := client.CanonicalWithChain(event, chain)
	if err != nil {
		panic(err)
	}
	event.InitialEntityKid = entityKid
	event.InitialEntitySignature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.entityKey, signed))
	entry, err := client.EntryBytesWithChain(event, chain)
	if err != nil {
		panic(err)
	}
	s.log = append(s.log, entry)
}
