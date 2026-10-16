package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	jwxkey "github.com/lestrrat-go/jwx/v3/jwk"
	formatlog "github.com/transparency-dev/formats/log"
	"golang.org/x/mod/sumdb/note"

	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/tlog"
)

// The log as dnsid-go sees it. The SDK's registry client drives the
// reference API over HTTP, and its managed-issuance coordinator prepares,
// countersigns and submits the ISSUANCE. Its verifier then reads the
// stream back through the record's lr from the real tiled log, checking
// the checkpoint signature, inclusion, both lifecycle signatures and the
// stream chain. That is what makes lr point at a live stream.

// sdkServer is the server on a real log, reachable at a loopback base
// URL, with the SDK's registry client pointed at it. Registration and the
// challenge go through the handler in-process, since the SDK's CreateAgent
// refuses the http ku URL a loopback base URL gives. The SDK's client is
// used for what is under test, the prepared-event routes.
type sdkServer struct {
	handler http.Handler
	log     *tlog.Log
	store   *registry.MemoryStore
	client  *dnsid.HTTPRegistryClient
	entity  jwxkey.Key
}

func newSDKServer(t *testing.T) *sdkServer {
	t.Helper()
	srv := httptest.NewUnstartedServer(nil)
	base := "http://" + srv.Listener.Addr().String()
	prefix := base + "/log"
	origin, err := tlog.OriginFromLogPrefix(prefix)
	if err != nil {
		t.Fatal(err)
	}
	lg, err := tlog.Open(t.Context(), tlog.Config{Dir: t.TempDir(), Origin: origin, Scope: "testnet", CheckpointInterval: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lg.Close() })
	pub, entityKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := &registry.MemoryStore{}
	handler := New(Deps{
		Authenticator: Anonymous{}, Store: store, Zone: testZone, BaseURL: base,
		EntityKey: entityKey, Log: lg, LogWriter: lg, LogPrefix: prefix,
	})
	srv.Config.Handler = handler
	srv.Start()
	t.Cleanup(srv.Close)
	client, err := dnsid.NewRegistryClientWithOptions(base)
	if err != nil {
		t.Fatal(err)
	}
	entity, err := jwxkey.Import(pub)
	if err != nil {
		t.Fatal(err)
	}
	return &sdkServer{handler: handler, log: lg, store: store, client: client, entity: entity}
}

// issuanceStore is the SDK's durable issuance state, in memory.
type issuanceStore struct {
	mu sync.Mutex
	m  map[string]*c2sptlog.ManagedIssuanceState
}

func (s *issuanceStore) CreateManagedIssuance(_ context.Context, state *c2sptlog.ManagedIssuanceState) (*c2sptlog.ManagedIssuanceState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.m[state.Domain]; ok {
		return existing, nil
	}
	if s.m == nil {
		s.m = map[string]*c2sptlog.ManagedIssuanceState{}
	}
	s.m[state.Domain] = state
	return nil, nil
}

func (s *issuanceStore) LoadManagedIssuance(_ context.Context, domain string) (*c2sptlog.ManagedIssuanceState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[domain], nil
}

func (s *issuanceStore) PersistManagedIssuance(_ context.Context, state *c2sptlog.ManagedIssuanceState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[state.Domain] = state
	return nil
}

// registerAndActivate registers an agent and answers its challenge
// through the handler, returning it ACTIVE with its log reference.
func (s *sdkServer) registerAndActivate(t *testing.T, name string) *sdkAgent {
	t.Helper()
	return activateSDKAgent(t, s.handler, name)
}

// issue runs the SDK's managed ISSUANCE against the server and returns
// the accepted state.
func (s *sdkServer) issue(t *testing.T, domain, logRef string, keys *dnsid.LocalKeyProvider) *c2sptlog.ManagedIssuanceState {
	t.Helper()
	client, err := c2sptlog.New(logRef)
	if err != nil {
		t.Fatal(err)
	}
	state, err := c2sptlog.BeginManagedIssuance(t.Context(), c2sptlog.ManagedIssuanceOptions{
		Domain: domain, GovernanceID: testZone, Client: client, EntityPublicKey: s.entity, KeyProvider: keys,
		RegistryClient: s.client, IdempotencyKey: "issue-" + domain, Store: &issuanceStore{},
		ActivationControl: c2sptlog.ManagedIssuanceActivationControllerFunc(func(context.Context, bool) error { return nil }),
	})
	if err != nil {
		t.Fatalf("BeginManagedIssuance: %v", err)
	}
	if state.Submission == nil || state.Submission.State != dnsid.SubmissionStateAccepted || state.Submission.Index == nil {
		t.Fatalf("submission = %+v, want accepted with an index", state.Submission)
	}
	return state
}

// verifier is the SDK's c2sp-tlog client over the live log: a scan of
// the log named by lr, trusted through the policy the server serves.
// Every read verifies inclusion, signatures and the chain, and a signer
// for a rotation can see the stream's current key.
func (s *sdkServer) verifier(t *testing.T, logRef string) *c2sptlog.Client {
	t.Helper()
	policy, err := c2sptlog.ParsePolicy(s.log.Policy())
	if err != nil {
		t.Fatal(err)
	}
	source, err := c2sptlog.NewScanSource(policy, c2sptlog.ScanSourceConfig{Transport: http.DefaultTransport})
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := c2sptlog.New(logRef, c2sptlog.WithSource(source), c2sptlog.WithPolicy(policy))
	if err != nil {
		t.Fatal(err)
	}
	return verifier
}

// history reads the agent's stream back the way the SDK's verifier does.
func (s *sdkServer) history(t *testing.T, logRef, domain string) []dnsidlog.LogEvent {
	t.Helper()
	events, err := s.verifier(t, logRef).RebuildHistory(t.Context(), domain)
	if err != nil {
		t.Fatalf("dnsid-go cannot rebuild the stream from the log: %v", err)
	}
	return events
}

func TestSDKIssuance(t *testing.T) {
	s := newSDKServer(t)
	alice := s.registerAndActivate(t, "alice")
	keys, domain, logRef := alice.keys, alice.domain, alice.logRef

	state := s.issue(t, domain, logRef, keys)
	if *state.Submission.Index != 0 || state.Submission.LogRef != logRef+"@0" {
		t.Fatalf("submission = %+v", state.Submission)
	}

	events := s.history(t, logRef, domain)
	if len(events) != 1 || events[0].Type != dnsidlog.LogEventIssuance || events[0].Domain != domain || events[0].GovernanceID != testZone {
		t.Fatalf("history = %+v, want one ISSUANCE for %s", events, domain)
	}
	kid, _ := keys.JWK().KeyID()
	if events[0].InitialOperationalKid != kid {
		t.Fatalf("ISSUANCE countersigned by %q, want %q", events[0].InitialOperationalKid, kid)
	}

	t.Run("resume resubmits the same bytes", func(t *testing.T) {
		client, _ := c2sptlog.New(logRef)
		store := &issuanceStore{m: map[string]*c2sptlog.ManagedIssuanceState{domain: state}}
		state.Submission = nil
		resumed, err := c2sptlog.ResumeManagedIssuance(t.Context(), c2sptlog.ResumeManagedIssuanceOptions{
			Domain: domain, Client: client, EntityPublicKey: s.entity, KeyProvider: keys, RegistryClient: s.client, Store: store,
			ActivationControl: c2sptlog.ManagedIssuanceActivationControllerFunc(func(context.Context, bool) error { return nil }),
		})
		if err != nil {
			t.Fatalf("ResumeManagedIssuance: %v", err)
		}
		if resumed.Submission == nil || resumed.Submission.State != dnsid.SubmissionStateAccepted || *resumed.Submission.Index != 0 {
			t.Fatalf("resumed submission = %+v", resumed.Submission)
		}
		if got := s.history(t, logRef, domain); len(got) != 1 {
			t.Fatalf("history after the resubmission has %d events", len(got))
		}
	})
}

// TestSDKLifecycle ends two issued agents and reads their streams back
// through the SDK's verifier: the REVOCATION and RETIREMENT the registry
// signed chain to the ISSUANCE, and non-revocation fails for the ended
// agents and holds for a live one.
func TestSDKLifecycle(t *testing.T) {
	s := newSDKServer(t)
	alice, bob, carol := s.registerAndActivate(t, "alice"), s.registerAndActivate(t, "bob"), s.registerAndActivate(t, "carol")
	for _, a := range []*sdkAgent{alice, bob, carol} {
		s.issue(t, a.domain, a.logRef, a.keys)
	}
	if rec := do(t, s.handler, http.MethodPost, "/api/v1/agent/"+alice.domain+"/revoke", RevokeAgentRequest{Reason: KeyCompromise}); rec.Code != http.StatusOK {
		t.Fatalf("revoke = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := do(t, s.handler, http.MethodPost, "/api/v1/agent/"+bob.domain+"/retire", nil); rec.Code != http.StatusOK {
		t.Fatalf("retire = %d: %s", rec.Code, rec.Body.String())
	}

	events := s.history(t, alice.logRef, alice.domain)
	if len(events) != 2 || events[1].Type != dnsidlog.LogEventRevocation || events[1].Reason != "keyCompromise" {
		t.Fatalf("alice's history = %+v, want ISSUANCE then REVOCATION keyCompromise", events)
	}
	events = s.history(t, bob.logRef, bob.domain)
	if len(events) != 2 || events[1].Type != dnsidlog.LogEventRetirement {
		t.Fatalf("bob's history = %+v, want ISSUANCE then RETIREMENT", events)
	}

	policy, err := c2sptlog.ParsePolicy(s.log.Policy())
	if err != nil {
		t.Fatal(err)
	}
	// Non-revocation needs a checkpoint time; with no witness to cosign
	// one, the verifier's policy supplies it.
	policy.MaxCheckpointAge = time.Hour
	policy.CheckpointTime = func(*formatlog.Checkpoint, *note.Note) (time.Time, error) { return time.Now(), nil }
	source, err := c2sptlog.NewScanSource(policy, c2sptlog.ScanSourceConfig{Transport: http.DefaultTransport})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		agent *sdkAgent
		live  bool
	}{{alice, false}, {bob, false}, {carol, true}} {
		verifier, err := c2sptlog.New(tc.agent.logRef, c2sptlog.WithSource(source), c2sptlog.WithPolicy(policy))
		if err != nil {
			t.Fatal(err)
		}
		_, err = verifier.VerifyNonRevocation(t.Context(), tc.agent.domain, time.Now())
		if (err == nil) != tc.live {
			t.Fatalf("VerifyNonRevocation(%s) = %v, want live=%v", tc.agent.domain, err, tc.live)
		}
	}
}

// rotationStore is the SDK's durable rotation state, in memory.
type rotationStore struct {
	mu    sync.Mutex
	state *c2sptlog.ManagedKeyRotationState
}

func (s *rotationStore) PersistManagedKeyRotation(_ context.Context, state *c2sptlog.ManagedKeyRotationState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state = state
	return nil
}

// TestSDKKeyRotation rotates an issued agent's key with the SDK's managed
// rotation and reads the stream back: the KEY_ROTATION chains to the
// ISSUANCE, the JWKS serves the new key, and a revocation chains on.
func TestSDKKeyRotation(t *testing.T) {
	s := newSDKServer(t)
	alice := s.registerAndActivate(t, "alice")
	s.issue(t, alice.domain, alice.logRef, alice.keys)
	oldKid, _ := alice.keys.JWK().KeyID()
	// The SDK signs a rotation only after reading the stream's current key
	// from the log, so its client here is the verifying one.
	rotation, err := c2sptlog.RotateManagedOperationalKey(t.Context(), c2sptlog.ManagedKeyRotationOptions{
		Domain: alice.domain, Client: s.verifier(t, alice.logRef), KeyProvider: alice.keys, RegistryClient: s.client, IdempotencyKey: "rotate-1",
		Store:              &rotationStore{},
		ApplicationSigning: c2sptlog.ApplicationSigningControllerFunc(func(context.Context, bool) error { return nil }),
	})
	if err != nil {
		t.Fatalf("RotateManagedOperationalKey: %v", err)
	}
	if !rotation.Activated || rotation.ApplicationSigningPaused || rotation.Submission == nil || rotation.Submission.State != dnsid.SubmissionStateAccepted || *rotation.Submission.Index != 1 {
		t.Fatalf("rotation = %+v", rotation)
	}
	newKid, _ := alice.keys.JWK().KeyID()
	if newKid == oldKid || newKid != rotation.NewKid {
		t.Fatalf("the provider's active key is %s, want the new key %s", newKid, rotation.NewKid)
	}

	events := s.history(t, alice.logRef, alice.domain)
	if len(events) != 2 || events[1].Type != dnsidlog.LogEventKeyRotation || events[1].NewOperationalThumbprint != newKid || events[1].PreviousOperationalThumbprint != oldKid {
		t.Fatalf("history = %+v, want ISSUANCE then KEY_ROTATION to %s", events, newKid)
	}
	rec := getHosted(t, s.handler, http.MethodGet, alice.domain, registry.OperationalKeyPath)
	var set keySet
	decodeJSON(t, rec, &set)
	if len(set.Keys) != 1 || string(set.Keys[0]["kid"]) != `"`+newKid+`"` {
		t.Fatalf("JWKS = %s", rec.Body.String())
	}

	if rec := do(t, s.handler, http.MethodPost, "/api/v1/agent/"+alice.domain+"/revoke", RevokeAgentRequest{Reason: OwnerRequest}); rec.Code != http.StatusOK {
		t.Fatalf("revoke = %d", rec.Code)
	}
	events = s.history(t, alice.logRef, alice.domain)
	if len(events) != 3 || events[2].Type != dnsidlog.LogEventRevocation {
		t.Fatalf("history = %+v, want the REVOCATION after the rotation", events)
	}
}
