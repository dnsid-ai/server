package coredns_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dnsid-ai/server/dnsprovider/coredns"
	"github.com/dnsid-ai/server/dnsprovidertest"
	"github.com/dnsid-ai/server/registry"
)

const zone = "example.test"

// open returns a provider over a fresh zone file in a temporary directory.
func open(t *testing.T) *coredns.Provider {
	t.Helper()
	p, err := coredns.Open(coredns.Config{ZoneFile: filepath.Join(t.TempDir(), zone+".zone"), Zone: zone})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return p
}

func TestContract(t *testing.T) {
	dnsprovidertest.Run(t, func(t *testing.T) registry.DNSProvider { return open(t) })
}

// TestZoneFile checks what the contract cannot see: the file a publish
// writes, parsed back by an independent reader, holds the SOA and NS the
// provider was configured with and the TXT record at _dnsid.<fqdn>, and a
// record over 255 bytes is split into strings a resolver joins back.
func TestZoneFile(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), zone+".zone")
	p, err := coredns.Open(coredns.Config{
		ZoneFile:    path,
		Zone:        zone,
		TTL:         30 * time.Second,
		Nameservers: []string{"ns1.example.test", "ns2.example.test"},
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	long := "v=dnsid1;" + strings.Repeat("x", 300)
	if err := p.PublishRecord(ctx, "agent.example.test", long); err != nil {
		t.Fatalf("PublishRecord: %v", err)
	}
	if err := p.PublishRecord(ctx, "Other.Example.Test.", `v=dnsid1;q="quoted";b=back\slash`); err != nil {
		t.Fatalf("PublishRecord(other): %v", err)
	}

	z := readZone(t, path)
	soa, ok := z.rrs["example.test. SOA"]
	if !ok || len(soa) != 1 {
		t.Fatalf("SOA records at the apex = %v, want exactly one", soa)
	}
	if fields := strings.Fields(soa[0].rdata); len(fields) != 7 || fields[0] != "ns1.example.test." || fields[1] != "hostmaster.example.test." {
		t.Errorf("SOA rdata = %q, want ns1.example.test. hostmaster.example.test. and five timers", soa[0].rdata)
	}
	if ns := z.rrs["example.test. NS"]; len(ns) != 2 || ns[0].rdata != "ns1.example.test." || ns[1].rdata != "ns2.example.test." {
		t.Errorf("NS records = %v, want ns1 and ns2", ns)
	}

	txt := z.rrs["_dnsid.agent.example.test. TXT"]
	if len(txt) != 1 {
		t.Fatalf("TXT records at _dnsid.agent.example.test = %v, want exactly one", txt)
	}
	if txt[0].ttl != 30 {
		t.Errorf("TXT ttl = %d, want 30", txt[0].ttl)
	}
	if len(txt[0].strings) != 2 || len(txt[0].strings[0]) != 255 {
		t.Errorf("TXT strings = %d of lengths %v, want 2 with the first 255 bytes long", len(txt[0].strings), lengths(txt[0].strings))
	}
	if got := strings.Join(txt[0].strings, ""); got != long {
		t.Errorf("TXT joined = %q, want the published record", got)
	}

	other := z.rrs["_dnsid.other.example.test. TXT"]
	if len(other) != 1 || strings.Join(other[0].strings, "") != `v=dnsid1;q="quoted";b=back\slash` {
		t.Errorf("TXT at _dnsid.other.example.test = %v, want the record with its quote and backslash intact", other)
	}

	if err := p.RemoveRecord(ctx, "agent.example.test"); err != nil {
		t.Fatalf("RemoveRecord: %v", err)
	}
	z = readZone(t, path)
	if _, ok := z.rrs["_dnsid.agent.example.test. TXT"]; ok {
		t.Error("TXT record still in the file after remove")
	}
	if _, ok := z.rrs["_dnsid.other.example.test. TXT"]; !ok {
		t.Error("the other agent's TXT record vanished with the removed one")
	}
}

// TestSerial checks that every write bumps the SOA serial, which is what
// the CoreDNS file plugin watches to reload the zone.
func TestSerial(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), zone+".zone")
	p, err := coredns.Open(coredns.Config{ZoneFile: path, Zone: zone})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	last := readZone(t, path).serial
	steps := []struct {
		name string
		do   func() error
	}{
		{"publish", func() error { return p.PublishRecord(ctx, "a.example.test", "v=dnsid1;one") }},
		{"update", func() error { return p.UpdateRecord(ctx, "a.example.test", "v=dnsid1;two") }},
		{"remove", func() error { return p.RemoveRecord(ctx, "a.example.test") }},
	}
	for _, s := range steps {
		if err := s.do(); err != nil {
			t.Fatalf("%s: %v", s.name, err)
		}
		got := readZone(t, path).serial
		if got <= last {
			t.Fatalf("serial after %s = %d, want above %d", s.name, got, last)
		}
		last = got
	}
	// A refused change writes nothing.
	if err := p.UpdateRecord(ctx, "a.example.test", "v=dnsid1"); !errors.Is(err, registry.ErrNotFound) {
		t.Fatalf("UpdateRecord(removed) = %v, want ErrNotFound", err)
	}
	if got := readZone(t, path).serial; got != last {
		t.Fatalf("serial after a refused update = %d, want %d unchanged", got, last)
	}
}

// TestReopen checks that the file is the state: a provider opened on an
// existing file holds the records in it and continues the serial.
func TestReopen(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), zone+".zone")
	cfg := coredns.Config{ZoneFile: path, Zone: zone}
	p, err := coredns.Open(cfg)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	long := "v=dnsid1;" + strings.Repeat("y", 600)
	if err := p.PublishRecord(ctx, "a.example.test", long); err != nil {
		t.Fatalf("PublishRecord: %v", err)
	}
	if err := p.PublishRecord(ctx, "b.example.test", "v=dnsid1;b"); err != nil {
		t.Fatalf("PublishRecord(b): %v", err)
	}
	serial := readZone(t, path).serial

	p, err = coredns.Open(cfg)
	if err != nil {
		t.Fatalf("second Open: %v", err)
	}
	if got := readZone(t, path).serial; got <= serial {
		t.Errorf("serial after reopen = %d, want above %d", got, serial)
	}
	if got, ok := p.Record("a.example.test"); !ok || got != long {
		t.Errorf("Record(a) after reopen = %q, %v; want the long record", got, ok)
	}
	if err := p.PublishRecord(ctx, "a.example.test", "v=dnsid1"); !errors.Is(err, registry.ErrAlreadyExists) {
		t.Errorf("PublishRecord(a) after reopen = %v, want ErrAlreadyExists", err)
	}
	if err := p.UpdateRecord(ctx, "b.example.test", "v=dnsid1;b2"); err != nil {
		t.Errorf("UpdateRecord(b) after reopen: %v", err)
	}
	if err := p.RemoveRecord(ctx, "a.example.test"); err != nil {
		t.Errorf("RemoveRecord(a) after reopen: %v", err)
	}
	z := readZone(t, path)
	if _, ok := z.rrs["_dnsid.a.example.test. TXT"]; ok {
		t.Error("a's record still in the file after remove")
	}
	if b := z.rrs["_dnsid.b.example.test. TXT"]; len(b) != 1 || strings.Join(b[0].strings, "") != "v=dnsid1;b2" {
		t.Errorf("b's record after update = %v, want v=dnsid1;b2", b)
	}
}

// TestOpenRewritesConfiguredRecords checks that the SOA and NS come from
// the configuration, not the file: an operator who changes the nameservers
// sees the new ones after a restart.
func TestOpenRewritesConfiguredRecords(t *testing.T) {
	path := filepath.Join(t.TempDir(), zone+".zone")
	if _, err := coredns.Open(coredns.Config{ZoneFile: path, Zone: zone, Nameservers: []string{"old.example.test"}}); err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := coredns.Open(coredns.Config{ZoneFile: path, Zone: zone, Nameservers: []string{"new.example.test"}}); err != nil {
		t.Fatalf("second Open: %v", err)
	}
	ns := readZone(t, path).rrs["example.test. NS"]
	if len(ns) != 1 || ns[0].rdata != "new.example.test." {
		t.Fatalf("NS after reopen = %v, want new.example.test.", ns)
	}
}

func TestOpenRefuses(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	tests := []struct {
		name string
		cfg  coredns.Config
	}{
		{"no zone file", coredns.Config{Zone: zone}},
		{"no zone", coredns.Config{ZoneFile: filepath.Join(dir, "x.zone")}},
		{"zone with a space", coredns.Config{ZoneFile: filepath.Join(dir, "x.zone"), Zone: "bad zone"}},
		{"negative ttl", coredns.Config{ZoneFile: filepath.Join(dir, "x.zone"), Zone: zone, TTL: -time.Second}},
		{"nameserver with a space", coredns.Config{ZoneFile: filepath.Join(dir, "x.zone"), Zone: zone, Nameservers: []string{"ns 1"}}},
		{"file for another zone", coredns.Config{ZoneFile: write("other.zone", "$ORIGIN other.test.\n@ IN SOA ns1.other.test. hostmaster.other.test. 1 7200 3600 1209600 300\n"), Zone: zone}},
		{"file with a record this server does not manage", coredns.Config{ZoneFile: write("a.zone", "$ORIGIN example.test.\n@ IN SOA ns1.example.test. hostmaster.example.test. 1 7200 3600 1209600 300\nwww IN A 192.0.2.1\n"), Zone: zone}},
		{"file with a TXT outside _dnsid", coredns.Config{ZoneFile: write("b.zone", "$ORIGIN example.test.\n@ IN SOA ns1.example.test. hostmaster.example.test. 1 7200 3600 1209600 300\nagent IN TXT \"hello\"\n"), Zone: zone}},
		{"file with two TXT for one agent", coredns.Config{ZoneFile: write("c.zone", "$ORIGIN example.test.\n@ IN SOA ns1.example.test. hostmaster.example.test. 1 7200 3600 1209600 300\n_dnsid.a IN TXT \"one\"\n_dnsid.a IN TXT \"two\"\n"), Zone: zone}},
		{"file with an unterminated string", coredns.Config{ZoneFile: write("d.zone", "$ORIGIN example.test.\n@ IN SOA ns1.example.test. hostmaster.example.test. 1 7200 3600 1209600 300\n_dnsid.a IN TXT \"one\n"), Zone: zone}},
		{"file without an SOA", coredns.Config{ZoneFile: write("e.zone", "$ORIGIN example.test.\n_dnsid.a IN TXT \"one\"\n"), Zone: zone}},
		{"file with an include", coredns.Config{ZoneFile: write("f.zone", "$ORIGIN example.test.\n$INCLUDE other.zone\n@ IN SOA ns1.example.test. hostmaster.example.test. 1 7200 3600 1209600 300\n"), Zone: zone}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := coredns.Open(tt.cfg); err == nil {
				t.Fatal("Open returned nil, want an error")
			}
		})
	}
}

// TestOpenReadsHandWrittenFile checks that the reader accepts the forms a
// person, not only this writer, would use: relative names, @, a missing
// class or TTL, comments, a parenthesised SOA and an escaped string.
func TestOpenReadsHandWrittenFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), zone+".zone")
	content := `; hand-written
$ORIGIN example.test.
$TTL 3600
@ IN SOA ns1 hostmaster ( 41 ; serial
    7200 3600 1209600 300 )
@ NS ns1.example.test.
_dnsid.a 60 IN TXT "v=dnsid1;" "x=\"q\"\\" ; comment after
_dnsid.B.example.test. TXT "v=dnsid1;b"
`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := coredns.Open(coredns.Config{ZoneFile: path, Zone: zone})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if got, ok := p.Record("a.example.test"); !ok || got != `v=dnsid1;x="q"\` {
		t.Errorf("Record(a) = %q, %v", got, ok)
	}
	if got, ok := p.Record("b.example.test"); !ok || got != "v=dnsid1;b" {
		t.Errorf("Record(b) = %q, %v", got, ok)
	}
	if got := readZone(t, path).serial; got != 42 {
		t.Errorf("serial after open = %d, want 42", got)
	}
}

func TestOutsideZone(t *testing.T) {
	p := open(t)
	err := p.PublishRecord(t.Context(), "agent.other.test", "v=dnsid1")
	if !errors.Is(err, coredns.ErrOutsideZone) {
		t.Fatalf("PublishRecord(outside the zone) = %v, want ErrOutsideZone", err)
	}
	if err := p.PublishRecord(t.Context(), zone, "v=dnsid1"); err != nil {
		t.Fatalf("PublishRecord(the apex itself): %v", err)
	}
}

func TestCancelledWritesNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), zone+".zone")
	p, err := coredns.Open(coredns.Config{ZoneFile: path, Zone: zone})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	before := readZone(t, path).serial
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := p.PublishRecord(ctx, "a.example.test", "v=dnsid1"); !errors.Is(err, context.Canceled) {
		t.Fatalf("PublishRecord(cancelled) = %v", err)
	}
	if got := readZone(t, path).serial; got != before {
		t.Fatalf("a cancelled publish rewrote the file: serial %d, was %d", got, before)
	}
}

// TestNoTempFileLeft checks that the atomic write leaves only the zone
// file behind.
func TestNoTempFileLeft(t *testing.T) {
	dir := t.TempDir()
	p, err := coredns.Open(coredns.Config{ZoneFile: filepath.Join(dir, zone+".zone"), Zone: zone})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := p.PublishRecord(t.Context(), "a.example.test", "v=dnsid1"); err != nil {
		t.Fatalf("PublishRecord: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != zone+".zone" {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("directory holds %v, want only the zone file", names)
	}
}

// TestOpenCreatesDirectory checks that a zone file under a directory that
// does not exist yet is created along with it, as the data volume is empty
// on first start.
func TestOpenCreatesDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "zones", "nested", zone+".zone")
	if _, err := coredns.Open(coredns.Config{ZoneFile: path, Zone: zone}); err != nil {
		t.Fatalf("Open: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("zone file not written on open: %v", err)
	}
	if info.Mode().Perm()&0o044 == 0 {
		t.Fatalf("zone file mode %v is not readable by the nameserver", info.Mode())
	}
}

func lengths(ss []string) []int {
	out := make([]int, len(ss))
	for i, s := range ss {
		out[i] = len(s)
	}
	return out
}
