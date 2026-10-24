package tui

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/conformance"
)

const (
	stubAgent     = "a.test"
	stubEntityKey = `{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","kid":"entity","alg":"EdDSA"}`
)

// stubRegistry answers what the HTTP source reads: the routes on the
// base URL, the operational key on the agent's host, the entity key, and
// the record route with a canonical record built with dnsid-go. The
// status document and the log answer 404, as a registry that lacks them.
func stubRegistry(t *testing.T) *httptest.Server {
	t.Helper()
	canonical := string((&dnsid.TXTRecord{
		Version:      dnsid.DefaultPublishProfile,
		GovernanceID: "test",
		EntityKeyURI: "https://test/.well-known/dnsid/entity.jwks",
		KeyURI:       "https://a.test/.well-known/jwks.json",
		LogRef:       "c2sp-tlog:https://test/log",
		StatusURI:    "https://test/.well-known/dnsid/status/a.test",
	}).CanonicalContent())
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("GET /version", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"version":"test"}`))
	})
	mux.HandleFunc("GET /api/v1/agent/{fqdn}/status", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("fqdn") != stubAgent {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = fmt.Fprintf(w, `{"id":%q,"publication_config":{"ku_url":"https://a.test/.well-known/jwks.json","ek_url":"https://test/.well-known/dnsid/entity.jwks","status_url":"https://test/.well-known/dnsid/status/a.test","log_ref":"c2sp-tlog:https://test/log","governance_id":"test"}}`, stubAgent)
	})
	mux.HandleFunc("GET /.well-known/dnsid/entity.jwks", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"keys":[` + stubEntityKey + `]}`))
	})
	mux.HandleFunc("POST /api/v1/agent/{fqdn}/record", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			SigningKid string `json:"signingKid"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		_ = json.NewEncoder(w).Encode(map[string]any{"fqdn": stubAgent, "canonicalContent": canonical, "signingKid": req.SigningKid, "tags": map[string]string{}})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"not_found"}`))
	})
	byHost := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.EqualFold(strings.TrimSuffix(r.Host, "."), stubAgent) && r.URL.Path == "/.well-known/jwks.json" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"keys":[]}`))
			return
		}
		mux.ServeHTTP(w, r)
	})
	srv := httptest.NewServer(byHost)
	t.Cleanup(srv.Close)
	return srv
}

func TestHTTPSourceReadsTheRoutesWithoutAnAgent(t *testing.T) {
	srv := stubRegistry(t)
	source := &HTTPSource{Target: &conformance.Target{BaseURL: srv.URL}}
	snap := source.Snapshot(context.Background(), "")
	require.Len(t, snap.Endpoints, 2)
	assert.Equal(t, "health", snap.Endpoints[0].Name)
	assert.Equal(t, http.StatusOK, snap.Endpoints[0].Status)
	assert.Equal(t, "version", snap.Endpoints[1].Name)
	assert.Nil(t, snap.Record)
	assert.False(t, snap.Taken.IsZero())
}

func TestHTTPSourceFollowsTheAgentsDocuments(t *testing.T) {
	srv := stubRegistry(t)
	source := &HTTPSource{Target: &conformance.Target{BaseURL: srv.URL}}
	snap := source.Snapshot(context.Background(), stubAgent)
	byName := map[string]Endpoint{}
	var names []string
	for _, ep := range snap.Endpoints {
		byName[ep.Name] = ep
		names = append(names, ep.Name)
	}
	assert.Equal(t, []string{"health", "version", "status", "ku", "ek", "su", "lr", "record"}, names)
	assert.Equal(t, http.StatusOK, byName["status"].Status)
	assert.Equal(t, "https://a.test/.well-known/jwks.json", byName["ku"].URL)
	assert.Equal(t, "a.test", byName["ku"].Host)
	assert.Equal(t, http.StatusOK, byName["ku"].Status, "fetched on the agent's host")
	assert.Equal(t, http.StatusOK, byName["ek"].Status)
	assert.Equal(t, http.StatusNotFound, byName["su"].Status)
	assert.Equal(t, "https://test/log/checkpoint", byName["lr"].URL)
	assert.Equal(t, http.StatusNotFound, byName["lr"].Status)
	assert.Equal(t, http.MethodPost, byName["record"].Method)
	assert.Equal(t, http.StatusOK, byName["record"].Status)
	assert.Contains(t, string(byName["record"].Body), `"signingKid":"entity"`, "the entity key's kid is sent")

	require.NotNil(t, snap.Record)
	require.NoError(t, snap.Record.Err)
	assert.Equal(t, dnsid.DefaultPublishProfile, snap.Record.Tags["v"])
	assert.Equal(t, "test", snap.Record.Tags["gi"])
	assert.Equal(t, "https://a.test/.well-known/jwks.json", snap.Record.Tags["ku"])
	assert.Equal(t, "https://test/.well-known/dnsid/entity.jwks", snap.Record.Tags["ek"])
	assert.Equal(t, "https://test/.well-known/dnsid/status/a.test", snap.Record.Tags["su"])
	assert.Equal(t, "c2sp-tlog:https://test/log", snap.Record.Tags["lr"])
	assert.Equal(t, []string{"v", "gi", "ku", "ek", "su", "lr"}, orderedTags(snap.Record.Tags))
}

func TestHTTPSourceNamesAnUnreachableTarget(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	source := &HTTPSource{Target: &conformance.Target{BaseURL: url}}
	snap := source.Snapshot(context.Background(), "")
	require.Len(t, snap.Endpoints, 2)
	assert.ErrorContains(t, snap.Endpoints[0].Err, "target_unreachable")
}

func TestParseRecordReportsWhatDnsidGoRefuses(t *testing.T) {
	rec := parseRecord([]byte(`{"canonicalContent":"v=dnsid1"}`))
	assert.Error(t, rec.Err)
	assert.Equal(t, "v=dnsid1", rec.TXT)
	assert.Nil(t, rec.Tags)
	assert.Error(t, parseRecord([]byte(`not json`)).Err)
}
