package scenarios_test

import (
	"crypto/x509"
	"net"
	"testing"

	"github.com/dnsid-ai/server/conformance"
)

// selfManagedTarget is newFakeRegistry with a host for the runner's
// self-managed agents: a throwaway CA, a listener on a free port, and the
// fake told to dial that port and trust that CA. That is how dnsid-server
// is told through --self-managed-resolve and --agent-ca-file.
func selfManagedTarget(t *testing.T, f *fakeRegistry) conformance.Target {
	t.Helper()
	if f == nil {
		f = &fakeRegistry{}
	}
	ca, err := conformance.NewSelfManagedCA()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	f.hostAddr = ln.Addr().String()
	f.hostCA = x509.NewCertPool()
	f.hostCA.AddCert(ca.Leaf)
	target := newFakeRegistry(t, f)
	target.SelfManaged = conformance.SelfManagedHost{Domain: "self-managed.example.test", Listener: ln, CA: ca}
	return target
}

func TestSelfManagedRegisterPasses(t *testing.T) {
	got := runSuite(t, newFakeRegistry(t, nil), conformance.SuiteSelfManaged, "self-managed-register")
	if got.Status != conformance.Pass {
		t.Fatalf("status = %s, want PASS: %+v", got.Status, got.Steps)
	}
	if got.Required() {
		t.Fatal("self-managed-register is tagged required; it is an optional feature")
	}
	want := []string{"register", "status-self-managed", "domain-required", "host-not-claimed"}
	if len(got.Steps) != len(want) {
		t.Fatalf("steps = %+v, want %v", got.Steps, want)
	}
	for i, name := range want {
		if got.Steps[i].Name != name {
			t.Fatalf("step %d = %q, want %q", i, got.Steps[i].Name, name)
		}
	}
}

func TestSelfManagedRegisterFails(t *testing.T) {
	cases := map[string]struct {
		fake *fakeRegistry
		step string
	}{
		"renamed under the zone":   {&fakeRegistry{selfManagedRename: true}, "register"},
		"status says dnsid":        {&fakeRegistry{managedWrong: true}, "status-self-managed"},
		"ku_url is http":           {&fakeRegistry{kuURLHTTP: true}, "status-self-managed"},
		"ku_url on another host":   {&fakeRegistry{kuURLHost: "registry.example"}, "status-self-managed"},
		"no challenge":             {&fakeRegistry{omitChallenge: true}, "status-self-managed"},
		"domain not required":      {&fakeRegistry{domainOptional: true}, "domain-required"},
		"registry claims the name": {&fakeRegistry{claimsSelfManaged: true}, "host-not-claimed"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := runSuite(t, newFakeRegistry(t, tc.fake), conformance.SuiteSelfManaged, "self-managed-register")
			if got.Status != conformance.Fail {
				t.Fatalf("status = %s, want FAIL: %+v", got.Status, got.Steps)
			}
			if failedStep(got) != tc.step {
				t.Fatalf("failed at %q, want %q: %+v", failedStep(got), tc.step, got.Steps)
			}
		})
	}
}

// TestSelfManagedPrecondition checks both scenarios report the feature
// being off, as a default dnsid-server does, as PRECONDITION with the
// self_managed_disabled code, and that self-managed-verify reports a
// runner with nothing to host from before touching the target.
func TestSelfManagedPrecondition(t *testing.T) {
	cases := map[string]struct {
		target   conformance.Target
		id       string
		wantCode string
		wantStep string
	}{
		"register with the feature off": {newFakeRegistry(t, &fakeRegistry{selfManagedOff: true}), "self-managed-register", "self_managed_disabled", "register"},
		"verify with the feature off":   {selfManagedTarget(t, &fakeRegistry{selfManagedOff: true}), "self-managed-verify", "self_managed_disabled", "register"},
		"verify with no host":           {newFakeRegistry(t, nil), "self-managed-verify", conformance.CodeMissingSelfManagedHost, "host-operational-key"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := runSuite(t, tc.target, conformance.SuiteSelfManaged, tc.id)
			if got.Status != conformance.Precondition || got.PreconditionCode != tc.wantCode {
				t.Fatalf("status = %s %q, want PRECONDITION %s: %+v", got.Status, got.PreconditionCode, tc.wantCode, got.Steps)
			}
			if failedStep(got) != tc.wantStep {
				t.Fatalf("stopped at %q, want %q", failedStep(got), tc.wantStep)
			}
		})
	}
}

func TestSelfManagedVerifyPasses(t *testing.T) {
	fake := &fakeRegistry{}
	got := runSuite(t, selfManagedTarget(t, fake), conformance.SuiteSelfManaged, "self-managed-verify")
	if got.Status != conformance.Pass {
		t.Fatalf("status = %s, want PASS: %+v", got.Status, got.Steps)
	}
	if got.Required() {
		t.Fatal("self-managed-verify is tagged required; it is an optional feature")
	}
	want := []string{"host-operational-key", "register", "answer-challenge", "status-ready", "key-fetched", "key-mismatch-refused", "untrusted-host-refused", "host-not-claimed", "cleanup"}
	if len(got.Steps) != len(want) {
		t.Fatalf("steps = %+v, want %v", got.Steps, want)
	}
	for i, name := range want {
		if got.Steps[i].Name != name {
			t.Fatalf("step %d = %q, want %q", i, got.Steps[i].Name, name)
		}
	}
	// The host is closed by cleanup, so its listener is free again.
	if _, err := net.Dial("tcp", fake.hostAddr); err == nil {
		t.Fatal("the runner's host is still listening after cleanup")
	}
}

func TestSelfManagedVerifyFails(t *testing.T) {
	cases := map[string]struct {
		fake *fakeRegistry
		step string
	}{
		"renamed under the zone":      {&fakeRegistry{selfManagedRename: true}, "register"},
		"every fetch fails":           {&fakeRegistry{neverFetches: true}, "answer-challenge"},
		"challenge never accepted":    {&fakeRegistry{stayProvision: true}, "status-ready"},
		"activated without a fetch":   {&fakeRegistry{noFetch: true}, "key-fetched"},
		"another hosted key accepted": {&fakeRegistry{acceptMismatch: true}, "key-mismatch-refused"},
		"certificate not checked":     {&fakeRegistry{skipTLSVerify: true}, "untrusted-host-refused"},
		"registry claims the name":    {&fakeRegistry{claimsSelfManaged: true}, "host-not-claimed"},
		"wrong code for a mismatch":   {&fakeRegistry{acceptMismatch: false, neverFetches: false, mismatchAsUnreachable: true}, "key-mismatch-refused"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := runSuite(t, selfManagedTarget(t, tc.fake), conformance.SuiteSelfManaged, "self-managed-verify")
			if got.Status != conformance.Fail {
				t.Fatalf("status = %s, want FAIL: %+v", got.Status, got.Steps)
			}
			if failedStep(got) != tc.step {
				t.Fatalf("failed at %q, want %q: %+v", failedStep(got), tc.step, got.Steps)
			}
		})
	}
}
