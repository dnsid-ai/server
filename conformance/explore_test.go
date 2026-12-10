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

package conformance_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/conformance"
	dnsidcrypto "github.com/dnsid-ai/server/crypto"
)

// exploreTarget serves l and the routes in api, and returns a Target
// reaching them through BaseURL.
func exploreTarget(t *testing.T, l *stubTLog, api map[string]string) *conformance.Target {
	t.Helper()
	mux := http.NewServeMux()
	write := func(w http.ResponseWriter, a answer) {
		w.WriteHeader(a.status)
		_, _ = w.Write([]byte(a.body))
	}
	l.register(t, mux, write)
	for pattern, body := range api {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, _ *http.Request) { write(w, answer{http.StatusOK, body}) })
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &conformance.Target{BaseURL: srv.URL}
}

// TestReadLog reads a log of two agents' ISSUANCE entries, a replayed
// duplicate, a RETIREMENT after it and an entry that is not JSON. The
// duplicate is refused and left out of its stream, so the RETIREMENT applies.
func TestReadLog(t *testing.T) {
	operational, entity := keyProvider(t, "rfc8037-private"), keyProvider(t, "ed25519-a-private")
	otherStream := "c2sp-tlog:public:" + stubTLogPrefix + "#b3RoZXI"
	first, err := issuanceEntry(t, logRef, stubFQDN, stubEntity, stubCreatedAt, operational.JWK(), entity, operational)
	require.NoError(t, err)
	second, err := issuanceEntry(t, otherStream, "other."+stubZone, stubEntity, stubCreatedAt, operational.JWK(), entity, operational)
	require.NoError(t, err)
	retirement := retirementAfter(t, first, stubFQDN, entity)
	l := &stubTLog{entries: [][]byte{first, second, first, retirement, []byte("not json")}}
	target := exploreTarget(t, l, nil)

	view, err := conformance.ReadLog(context.Background(), target, logRef)
	require.NoError(t, err)
	assert.NoError(t, view.CheckpointErr)
	assert.Equal(t, uint64(5), view.Checkpoint.Size)
	assert.Equal(t, 1, view.Witnesses)
	assert.Equal(t, 1, view.Quorum)
	require.Len(t, view.Entries, 5)

	e := view.Entries[0]
	assert.Equal(t, "ISSUANCE", e.Type)
	assert.Equal(t, stubFQDN, e.FQDN)
	assert.Equal(t, logRef, e.LR)
	assert.Equal(t, []string{"ae", "op"}, e.Signers)
	require.NoError(t, e.ReplayErr)
	assert.Equal(t, "ACTIVE", e.Head.State.Status)

	assert.NoError(t, view.Entries[1].ReplayErr, "another stream replays apart")
	assert.Error(t, view.Entries[2].ReplayErr, "a second ISSUANCE in a stream is refused")
	assert.Nil(t, view.Entries[2].Head)
	require.NoError(t, view.Entries[3].ReplayErr, "the refused duplicate is no part of the stream's history")
	assert.Equal(t, "RETIRED", view.Entries[3].Head.State.Status)
	assert.Error(t, view.Entries[4].ReplayErr)

	for _, i := range []int{1, 4} {
		size, err := view.Inclusion(context.Background(), target, view.Entries[i])
		require.NoError(t, err, "entry %d is proven in the log that was read, whatever its own lr", i)
		assert.Equal(t, uint64(5), size)
	}
}

// retirementAfter builds the RETIREMENT that follows the ISSUANCE issued
// for fqdn, signed by the entity key.
func retirementAfter(t *testing.T, issued []byte, fqdn string, entity dnsid.KeyProvider) []byte {
	t.Helper()
	client, err := c2sptlog.New(logRef)
	require.NoError(t, err)
	prepared, err := client.ParsePreparedEvent(issued)
	require.NoError(t, err)
	event, err := prepared.Event()
	require.NoError(t, err)
	chain := c2sptlog.Chain{Sequence: 1, PreviousEventID: c2sptlog.EventID(prepared.SignedBytes()),
		PreviousStateHash: dnsidcrypto.StateHash(fqdn, "ACTIVE", event.InitialEntityThumbprint, event.InitialOperationalThumbprint)}
	end := dnsidlog.LogEvent{Type: dnsidlog.LogEventRetirement, Domain: fqdn, Timestamp: stubCreatedAt.Add(time.Minute)}
	unsigned, err := client.PrepareEventWithChain(end, chain)
	require.NoError(t, err)
	sig, err := entity.Sign(unsigned.SignedBytes())
	require.NoError(t, err)
	end.InitialEntityKid, end.InitialEntitySignature = sig.Kid, base64.RawURLEncoding.EncodeToString(sig.Signature)
	signed, err := client.PrepareEventWithChain(end, chain)
	require.NoError(t, err)
	raw, err := signed.Bytes()
	require.NoError(t, err)
	return raw
}

// TestReadLogCheckpointVerdicts checks a checkpoint that fails acceptance
// only for its witness timestamp is read with the reason kept, and one
// whose root the tiles do not reproduce is not read.
func TestReadLogCheckpointVerdicts(t *testing.T) {
	entries := [][]byte{[]byte(`{"kind":"dnsid.lifecycle"}`)}

	view, err := conformance.ReadLog(context.Background(), exploreTarget(t, &stubTLog{entries: entries, cosignAt: staleTime()}, nil), logRef)
	require.NoError(t, err)
	assert.ErrorContains(t, view.CheckpointErr, "older than ten minutes")
	require.Len(t, view.Entries, 1)
	assert.Error(t, view.Entries[0].ReplayErr, "an entry that is no lifecycle event does not replay")

	_, err = conformance.ReadLog(context.Background(), exploreTarget(t, &stubTLog{entries: entries, root: merkleRoot([][]byte{[]byte("other")})}, nil), logRef)
	assert.ErrorContains(t, err, "scanner refused the log")
}

// TestLogRefFor learns the log from a named agent's status, and from the
// first listed agent's when none is named.
func TestLogRefFor(t *testing.T) {
	agent := `{"fqdn":"` + stubFQDN + `","record":{"lr":"` + logRef + `"}}`
	target := exploreTarget(t, &stubTLog{}, map[string]string{
		"GET /v2/agent":                         `{"agents":[` + agent + `]}`,
		"GET /v2/agent/" + stubFQDN + "/status": agent,
	})
	for name, fqdn := range map[string]string{"named": stubFQDN, "first listed": ""} {
		t.Run(name, func(t *testing.T) {
			lr, err := conformance.LogRefFor(context.Background(), target, fqdn)
			require.NoError(t, err)
			assert.Equal(t, logRef, lr)
		})
	}

	empty := exploreTarget(t, &stubTLog{}, map[string]string{"GET /v2/agent": `{"agents":[]}`})
	_, err := conformance.LogRefFor(context.Background(), empty, "")
	assert.ErrorContains(t, err, "lists no agents")
}
