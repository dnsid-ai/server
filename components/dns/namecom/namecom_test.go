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

package namecom_test

import (
	"cmp"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/components/dns/dnsprovidertest"
	"github.com/dnsid-ai/server/components/dns/namecom"
	"github.com/dnsid-ai/server/registry"
)

const zone, fqdn = "agents.example.test", "alice.agents.example.test"

// open is a provider over the fake's domain, empty meaning the first zone,
// as the plugin's default is the configured zone.
func open(t *testing.T, f *fake, domain string, zones ...string) *namecom.Provider {
	t.Helper()
	p, err := namecom.New(f.URL, username, token, cmp.Or(domain, zones[0]), zones, 0)
	require.NoError(t, err)
	return p
}

func agentRecords(fqdn, version string) []registry.Record {
	return []registry.Record{
		{Name: "_dnsid." + fqdn + ".", Type: "TXT", Value: "v=" + version},
		{Name: fqdn + ".", Type: "A", Value: "192.0.2.1"},
	}
}

// TestContract runs the contract with the domain as the zone itself, with
// two zones under a parent domain, and with one fake for every case.
func TestContract(t *testing.T) {
	t.Run("the domain is the zone", func(t *testing.T) {
		dnsprovidertest.Run(t, dnsprovidertest.Zones{Held: zone}, func(t *testing.T, zones ...string) dnsprovidertest.Provider {
			return open(t, newFake(t, zone), "", zones...)
		})
	})
	t.Run("zones under a parent domain", func(t *testing.T) {
		dnsprovidertest.Run(t, dnsprovidertest.ExampleZones, func(t *testing.T, zones ...string) dnsprovidertest.Provider {
			return open(t, newFake(t, "example.test"), "example.test", zones...)
		})
	})
	t.Run("one fake for every case", func(t *testing.T) {
		f := newFake(t, "example.test")
		p := open(t, f, "example.test", zone)
		t.Run("contract", func(t *testing.T) {
			dnsprovidertest.Run(t, dnsprovidertest.Zones{Held: zone}, func(t *testing.T, zones ...string) dnsprovidertest.Provider {
				return p
			})
		})
		assert.Empty(t, f.records("example.test"), "the run left records")
	})
}

// TestOperatorRecordsSurvive: records the operator wrote at an agent's
// names, and at the zone's apex, outlive the agent's publishes and its
// remove.
func TestOperatorRecordsSurvive(t *testing.T) {
	ctx := context.Background()
	f := newFake(t, zone)
	f.add(zone, "", "MX", "mail.example.test")
	f.add(zone, "", "TXT", "v=spf1 -all")
	f.add(zone, "alice", "MX", "mail.example.test")
	f.add(zone, "_dnsid.alice", "NS", "ns.example.test")
	operator := f.records(zone)
	p := open(t, f, "", zone)

	require.NoError(t, p.Publish(ctx, zone, zone, agentRecords(zone, "1")))
	require.NoError(t, p.Publish(ctx, zone, fqdn, agentRecords(fqdn, "1")))
	require.NoError(t, p.Publish(ctx, zone, fqdn, []registry.Record{{Name: "_dnsid." + fqdn, Type: "TXT", Value: "v=2"}}))
	apex, err := p.Lookup(ctx, zone)
	require.NoError(t, err)
	assert.Len(t, apex, 3, "Lookup returns the operator's records too")

	require.NoError(t, p.Remove(ctx, zone, fqdn))
	require.NoError(t, p.Remove(ctx, zone, zone))
	assert.ElementsMatch(t, operator, f.records(zone))
}

// TestPublishSendsOnlyChanges: an unchanged publish only lists, a changed
// TXT is one update, and a remove is one delete per record.
func TestPublishSendsOnlyChanges(t *testing.T) {
	ctx := context.Background()
	f := newFake(t, zone)
	p := open(t, f, "", zone)
	require.NoError(t, p.Publish(ctx, zone, fqdn, agentRecords(fqdn, "1")))
	assert.Equal(t, 2, f.count("POST records"))

	f.reset()
	require.NoError(t, p.Publish(ctx, zone, fqdn, agentRecords(fqdn, "1")))
	assert.Equal(t, map[string]int{"GET records": 1}, f.counts(), "an unchanged publish only lists")

	f.reset()
	require.NoError(t, p.Publish(ctx, zone, fqdn, agentRecords(fqdn, "2")))
	assert.Equal(t, map[string]int{"GET records": 1, "PUT records": 1}, f.counts(), "a changed TXT is updated in place")

	f.reset()
	require.NoError(t, p.Remove(ctx, zone, fqdn))
	assert.Equal(t, map[string]int{"GET records": 1, "DELETE records": 2}, f.counts())
}

// TestPaging: a domain with more records than one page lists every page,
// so the agent's records are found on the last.
func TestPaging(t *testing.T) {
	ctx := context.Background()
	f := newFake(t, zone)
	for _, host := range []string{"a", "b", "c", "d", "e", "f", "g"} {
		f.add(zone, host, "A", "192.0.2.9")
	}
	p := open(t, f, "", zone)
	require.NoError(t, p.Publish(ctx, zone, fqdn, agentRecords(fqdn, "1")))
	f.reset()
	got, err := p.Lookup(ctx, "_dnsid."+fqdn)
	require.NoError(t, err)
	assert.Len(t, got, 1)
	assert.Equal(t, 3, f.count("GET records"), "nine records are three pages of three")
}

// TestTTL: the provider publishes every record with its TTL and refuses
// one below Name.com's minimum.
func TestTTL(t *testing.T) {
	ctx := context.Background()
	f := newFake(t, zone)
	p, err := namecom.New(f.URL, username, token, zone, []string{zone}, time.Hour)
	require.NoError(t, err)
	require.NoError(t, p.Publish(ctx, zone, fqdn, agentRecords(fqdn, "1")))
	for _, r := range f.records(zone) {
		assert.Equal(t, 3600, r.TTL)
	}
	records, err := p.Lookup(ctx, fqdn)
	require.NoError(t, err)
	require.Len(t, records, 1)
	assert.Equal(t, time.Hour, records[0].TTL)

	// A new TTL updates the records already there in place.
	p5, err := namecom.New(f.URL, username, token, zone, []string{zone}, 5*time.Minute)
	require.NoError(t, err)
	f.reset()
	require.NoError(t, p5.Publish(ctx, zone, fqdn, agentRecords(fqdn, "1")))
	assert.Equal(t, map[string]int{"GET records": 1, "PUT records": 2}, f.counts())
	for _, r := range f.records(zone) {
		assert.Equal(t, 300, r.TTL)
	}

	_, err = namecom.New(f.URL, username, token, zone, []string{zone}, time.Minute)
	assert.ErrorContains(t, err, "minimum")
}

// TestRemoveOutsideZone checks that Remove refuses an agent name outside
// the zone it is given, even one in the same Name.com domain.
func TestRemoveOutsideZone(t *testing.T) {
	f := newFake(t, "example.test")
	f.add("example.test", "_dnsid.alice.other", "TXT", "v=1")
	f.add("example.test", "alice.other", "A", "192.0.2.1")
	before := f.records("example.test")
	p := open(t, f, "example.test", zone)
	err := p.Remove(context.Background(), zone, "alice.other.example.test")
	require.Error(t, err)
	assert.NotErrorIs(t, err, registry.ErrZoneNotHeld)
	assert.Equal(t, before, f.records("example.test"))
}

// TestErrorEchoesToken checks that an error answer quoting the token, as a
// proxy might, does not carry it into the error.
func TestErrorEchoesToken(t *testing.T) {
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, pass, _ := r.BasicAuth()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"message": "bad credentials " + pass})
	}))
	t.Cleanup(echo.Close)
	p, err := namecom.New(echo.URL, username, token, zone, []string{zone}, 0)
	require.NoError(t, err)
	_, err = p.HasZone(context.Background(), zone)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "bad credentials")
	assert.NotContains(t, err.Error(), token)
}

// TestForeignAddressRecords checks that an A or CNAME at the agent's name
// with no _dnsid TXT beside it is the operator's: Publish refuses it and
// Remove leaves it.
func TestForeignAddressRecords(t *testing.T) {
	ctx := context.Background()
	for _, rr := range []struct{ typ, answer string }{{"A", "192.0.2.9"}, {"CNAME", "web.example.com"}} {
		f := newFake(t, zone)
		f.add(zone, "alice", rr.typ, rr.answer)
		operator := f.records(zone)
		p := open(t, f, "", zone)
		f.reset()

		err := p.Publish(ctx, zone, fqdn, agentRecords(fqdn, "1"))
		require.Error(t, err, rr.typ)
		assert.Contains(t, err.Error(), fqdn)
		assert.Contains(t, err.Error(), rr.typ+" "+rr.answer)
		assert.Contains(t, err.Error(), "delete")
		assert.NotContains(t, err.Error(), token)
		require.NoError(t, p.Remove(ctx, zone, fqdn), rr.typ)
		assert.Equal(t, operator, f.records(zone), rr.typ)
		assert.Equal(t, map[string]int{"GET records": 2}, f.counts(), "%s: nothing is written", rr.typ)
	}
}

// TestAddressNeedsTXT checks that a record set with an address record and
// no _dnsid TXT is refused, since it would leave a record that looks the
// operator's.
func TestAddressNeedsTXT(t *testing.T) {
	f := newFake(t, zone)
	p := open(t, f, "", zone)
	err := p.Publish(context.Background(), zone, fqdn, []registry.Record{{Name: fqdn, Type: "A", Value: "192.0.2.1"}})
	require.Error(t, err)
	assert.Empty(t, f.records(zone))
}

// TestWriteOrder checks that a write cut short never leaves an address
// record without its TXT: Publish creates the TXT first and Remove deletes
// it last, so the retry finds the records its own.
func TestWriteOrder(t *testing.T) {
	ctx := context.Background()
	f := newFake(t, zone)
	p := open(t, f, "", zone)
	addressFirst := []registry.Record{{Name: fqdn, Type: "A", Value: "192.0.2.1"}, {Name: "_dnsid." + fqdn, Type: "TXT", Value: "v=1"}}
	failSecond := func(method string) {
		n := 0
		f.fail = func(r *http.Request) int {
			if r.Method == method {
				if n++; n == 2 {
					return http.StatusInternalServerError
				}
			}
			return 0
		}
	}

	failSecond(http.MethodPost)
	require.Error(t, p.Publish(ctx, zone, fqdn, addressFirst))
	require.Len(t, f.records(zone), 1)
	assert.Equal(t, "TXT", f.records(zone)[0].Type, "the TXT is created first")
	f.fail = nil
	require.NoError(t, p.Publish(ctx, zone, fqdn, addressFirst))
	require.Len(t, f.records(zone), 2)

	failSecond(http.MethodDelete)
	require.Error(t, p.Remove(ctx, zone, fqdn))
	require.Len(t, f.records(zone), 1)
	assert.Equal(t, "TXT", f.records(zone)[0].Type, "the TXT is deleted last")
	f.fail = nil
	require.NoError(t, p.Remove(ctx, zone, fqdn))
	assert.Empty(t, f.records(zone))
}

// TestFailureMidPublish: a publish that fails partway returns the error,
// and the next publish converges on the records asked for.
func TestFailureMidPublish(t *testing.T) {
	ctx := context.Background()
	f := newFake(t, zone)
	p := open(t, f, "", zone)
	creates := 0
	f.fail = func(r *http.Request) int {
		if r.Method == http.MethodPost {
			if creates++; creates == 2 {
				return http.StatusInternalServerError
			}
		}
		return 0
	}
	err := p.Publish(ctx, zone, fqdn, agentRecords(fqdn, "1"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "500")
	assert.Len(t, f.records(zone), 1, "the first record was written")

	f.fail = nil
	f.reset()
	require.NoError(t, p.Publish(ctx, zone, fqdn, agentRecords(fqdn, "1")))
	assert.Len(t, f.records(zone), 2)
	assert.Equal(t, map[string]int{"GET records": 1, "POST records": 1}, f.counts(), "the second publish writes only what is missing")
}

// TestErrors: a wrong token and a missing domain are errors that name the
// status and never the token; HasZone of a missing domain is false.
func TestErrors(t *testing.T) {
	ctx := context.Background()
	f := newFake(t, zone)
	wrong, err := namecom.New(f.URL, username, "wrong-token", zone, []string{zone}, 0)
	require.NoError(t, err)
	_, err = wrong.HasZone(ctx, zone)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "401")
	assert.Contains(t, err.Error(), "Unauthorized")
	assert.NotContains(t, err.Error(), "wrong-token")

	missing := open(t, f, "other.example.test", "other.example.test")
	held, err := missing.HasZone(ctx, "other.example.test")
	require.NoError(t, err)
	assert.False(t, held, "a domain not in the account is not held")
	err = missing.Publish(ctx, "other.example.test", "bob.other.example.test", agentRecords("bob.other.example.test", "1"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "404")

	f.fail = func(*http.Request) int { return http.StatusInternalServerError }
	p := open(t, f, "", zone)
	for _, err := range []error{
		p.Publish(ctx, zone, fqdn, agentRecords(fqdn, "1")),
		p.Remove(ctx, zone, fqdn),
		func() error { _, err := p.Lookup(ctx, fqdn); return err }(),
	} {
		require.Error(t, err)
		assert.NotContains(t, err.Error(), token)
	}
}

// TestRefusals: the provider publishes only an agent's _dnsid TXT and its
// address record, and is built only over zones at or under its domain.
func TestRefusals(t *testing.T) {
	ctx := context.Background()
	f := newFake(t, zone)
	p := open(t, f, "", zone)
	for _, r := range []registry.Record{
		{Name: fqdn, Type: "TXT", Value: "v=1"},
		{Name: fqdn, Type: "MX", Value: "mail.example.test"},
		{Name: "_dnsid." + fqdn, Type: "A", Value: "192.0.2.1"},
		{Name: "www." + fqdn, Type: "A", Value: "192.0.2.1"},
	} {
		err := p.Publish(ctx, zone, fqdn, []registry.Record{r})
		assert.Errorf(t, err, "%s %s", r.Name, r.Type)
		assert.NotErrorIs(t, err, registry.ErrZoneNotHeld)
	}
	assert.Empty(t, f.records(zone))

	for name, build := range map[string]func() error{
		"a zone outside the domain": func() error {
			_, err := namecom.New(f.URL, username, token, zone, []string{zone, "other.example.test"}, 0)
			return err
		},
		"no domain":   func() error { _, err := namecom.New(f.URL, username, token, "", []string{zone}, 0); return err },
		"no username": func() error { _, err := namecom.New(f.URL, "", token, zone, []string{zone}, 0); return err },
		"no token":    func() error { _, err := namecom.New(f.URL, username, "", zone, []string{zone}, 0); return err },
	} {
		assert.Error(t, build(), name)
	}
}

// TestDomainAboveZone checks that a zone under a Name.com domain, with no
// domain set, fails HasZone naming the domain rather than writing there.
func TestDomainAboveZone(t *testing.T) {
	f := newFake(t, "example.test")
	p := open(t, f, "", zone)
	_, err := p.HasZone(context.Background(), zone)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "set domain to example.test")
	assert.NotContains(t, err.Error(), token)
}

// TestLive runs the contract against a real Name.com account, outside CI.
// It is skipped unless DNSID_TEST_NAMECOM_TOKEN is set; see README.md.
func TestLive(t *testing.T) {
	tok := os.Getenv("DNSID_TEST_NAMECOM_TOKEN")
	if tok == "" {
		t.Skip("DNSID_TEST_NAMECOM_TOKEN is not set")
	}
	zones := dnsprovidertest.Zones{Held: os.Getenv("DNSID_TEST_NAMECOM_ZONE"), Other: os.Getenv("DNSID_TEST_NAMECOM_OTHER_ZONE")}
	require.NotEmpty(t, zones.Held, "DNSID_TEST_NAMECOM_ZONE is required")
	held := []string{zones.Held}
	if zones.Other != "" {
		held = append(held, zones.Other)
	}
	p, err := namecom.New(os.Getenv("DNSID_TEST_NAMECOM_URL"), os.Getenv("DNSID_TEST_NAMECOM_USERNAME"), tok,
		cmp.Or(os.Getenv("DNSID_TEST_NAMECOM_DOMAIN"), zones.Held), held, 0)
	require.NoError(t, err)
	dnsprovidertest.Run(t, zones, func(*testing.T, ...string) dnsprovidertest.Provider { return p })
}

// TestCNAMETarget: a CNAME whose target Name.com stores without the
// trailing dot is unchanged when it is published again with one.
func TestCNAMETarget(t *testing.T) {
	ctx := context.Background()
	f := newFake(t, zone)
	f.add(zone, "_dnsid.alice", "TXT", "v=1")
	f.add(zone, "alice", "CNAME", "ingress.example.com")
	p := open(t, f, "", zone)
	f.reset()
	require.NoError(t, p.Publish(ctx, zone, fqdn, []registry.Record{{Name: "_dnsid." + fqdn, Type: "TXT", Value: "v=1"}, {Name: fqdn, Type: "CNAME", Value: "ingress.example.com."}}))
	assert.Equal(t, map[string]int{"GET records": 1}, f.counts())
}
