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

package conformance

import (
	"net/http"
	"testing"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// answered is a world holding one answer, as a When step leaves it.
func answered(t *testing.T, status int, header http.Header, body string) *world {
	t.Helper()
	w := &world{}
	if header == nil {
		header = http.Header{"Content-Type": {"application/json"}}
	}
	require.NoError(t, w.sent("GET https://a.agents.test/.well-known/jwks.json", status, header, []byte(body), nil))
	return w
}

// TestTombstone checks the key document a revoked agent answers with,
// and that each wrong shape fails with a message naming it.
func TestTombstone(t *testing.T) {
	const good = `{"status":"revoked","reason":"keyCompromise"}`
	require.NoError(t, answered(t, http.StatusGone, nil, good).answersTombstone(http.StatusGone, "keyCompromise"))
	cases := map[string]struct {
		status int
		header http.Header
		body   string
		detail string
	}{
		"still the key":  {http.StatusOK, nil, `{"keys":[]}`, "want 410"},
		"not json":       {http.StatusGone, http.Header{"Content-Type": {"text/plain"}}, good, `Content-Type "text/plain"`},
		"another status": {http.StatusGone, nil, `{"status":"retired","reason":"keyCompromise"}`, `status "retired", want "revoked"`},
		"another reason": {http.StatusGone, nil, `{"status":"revoked","reason":"key_compromise"}`, `reason "key_compromise", want "keyCompromise"`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			err := answered(t, tc.status, tc.header, tc.body).answersTombstone(http.StatusGone, "keyCompromise")
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.detail)
		})
	}
}

// TestSameLifecycle checks that a repeated revoke must answer the body
// the first one did.
func TestSameLifecycle(t *testing.T) {
	w := answered(t, http.StatusOK, nil, `{"fqdn":"a.agents.test","state":"REVOKED"}`)
	require.NoError(t, w.keepLifecycle())
	require.NoError(t, w.answersSameLifecycle(http.StatusOK))
	require.NoError(t, w.sent("POST /revoke", http.StatusOK, http.Header{}, []byte(`{"fqdn":"a.agents.test","state":"REVOKED","dns":"pending"}`), nil))
	err := w.answersSameLifecycle(http.StatusOK)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "want the earlier answer")
	assert.ErrorContains(t, (&world{}).answersSameLifecycle(http.StatusOK), "holds no earlier answer")
}

// TestCacheableFor checks the cache rule the revoked su document carries.
func TestCacheableFor(t *testing.T) {
	for _, c := range []struct {
		lines []string
		ok    bool
	}{
		{[]string{"public, max-age=300"}, true},
		{[]string{"max-age=300,public"}, true},
		{[]string{"Public, Max-Age=300"}, true},
		{[]string{"public", "max-age=300"}, true},
		{[]string{"public, max-age=30"}, false},
		{[]string{"public, max- age=300"}, false},
		{[]string{"no-store"}, false},
		{nil, false},
	} {
		err := answered(t, http.StatusOK, http.Header{"Cache-Control": c.lines}, `{}`).cacheableFor(300)
		assert.Equalf(t, c.ok, err == nil, "Cache-Control %q: %v", c.lines, err)
	}
}

// TestRevalidatedOnUse checks the cache rule an ACTIVE agent's su and
// ku documents carry.
func TestRevalidatedOnUse(t *testing.T) {
	for _, c := range []struct {
		lines []string
		ok    bool
	}{
		{[]string{"no-cache"}, true},
		{[]string{"private,no-cache"}, true},
		{[]string{"No-Cache"}, true},
		{[]string{"private", "no-cache"}, true},
		{[]string{"no-store"}, true},
		{[]string{"no- cache"}, false},
		{[]string{"public, max-age=300"}, false},
		{[]string{"max-age=0"}, false},
		{nil, false},
	} {
		err := answered(t, http.StatusOK, http.Header{"Cache-Control": c.lines}, `{}`).revalidatedOnUse()
		assert.Equalf(t, c.ok, err == nil, "Cache-Control %q: %v", c.lines, err)
	}
}

// TestAbsentMarker checks the <absent> marker of an answer's table.
func TestAbsentMarker(t *testing.T) {
	w := answered(t, http.StatusOK, nil, `{"fqdn":"a","status_url":"u"}`)
	assert.NoError(t, w.expect("status", "<absent>"))
	assert.ErrorContains(t, w.expect("status_url", "<absent>"), "returned status_url u, want none")
}

// TestRevocationHistory checks the Then of revoke-log against the
// histories it must refuse.
func TestRevocationHistory(t *testing.T) {
	issuance := dnsidlog.LogEvent{Type: dnsidlog.LogEventIssuance}
	revocation := dnsidlog.LogEvent{Type: dnsidlog.LogEventRevocation, Reason: "keyCompromise"}
	cases := map[string]struct {
		events []dnsidlog.LogEvent
		detail string
	}{
		"no revocation":    {[]dnsidlog.LogEvent{issuance}, "holds ISSUANCE for a.agents.test, want ISSUANCE then REVOCATION"},
		"two revocations":  {[]dnsidlog.LogEvent{issuance, revocation, revocation}, "holds ISSUANCE, REVOCATION, REVOCATION"},
		"another reason":   {[]dnsidlog.LogEvent{issuance, {Type: dnsidlog.LogEventRevocation, Reason: "superseded"}}, `gives the reason "superseded", want "keyCompromise"`},
		"nothing verified": {nil, "holds no entry"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			w := &world{fqdn: "a.agents.test", tlogRead: true, events: tc.events}
			err := w.holdsRevocationEntry("keyCompromise")
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.detail)
		})
	}
	assert.ErrorContains(t, (&world{}).holdsRevocationEntry("keyCompromise"), "has not read the stream")
}

// TestRetirementHistory checks the Then of retirement-entry against the
// histories it must refuse.
func TestRetirementHistory(t *testing.T) {
	issuance := dnsidlog.LogEvent{Type: dnsidlog.LogEventIssuance}
	retirement := dnsidlog.LogEvent{Type: dnsidlog.LogEventRetirement}
	cases := map[string]struct {
		events []dnsidlog.LogEvent
		detail string
	}{
		"no retirement":    {[]dnsidlog.LogEvent{issuance}, "holds ISSUANCE for a.agents.test, want ISSUANCE then RETIREMENT"},
		"a revocation":     {[]dnsidlog.LogEvent{issuance, {Type: dnsidlog.LogEventRevocation, Reason: "keyCompromise"}}, "holds ISSUANCE, REVOCATION for a.agents.test, want ISSUANCE then RETIREMENT"},
		"two retirements":  {[]dnsidlog.LogEvent{issuance, retirement, retirement}, "holds ISSUANCE, RETIREMENT, RETIREMENT"},
		"a reason":         {[]dnsidlog.LogEvent{issuance, {Type: dnsidlog.LogEventRetirement, Reason: "superseded"}}, `gives the reason "superseded", want ""`},
		"nothing verified": {nil, "holds no entry"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			w := &world{fqdn: "a.agents.test", tlogRead: true, events: tc.events}
			err := w.holdsRetirementEntry()
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.detail)
		})
	}
	assert.ErrorContains(t, (&world{}).holdsRetirementEntry(), "has not read the stream")
}
