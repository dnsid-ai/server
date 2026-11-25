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

package tui

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/conformance"
)

func TestRecorderRecordsEachExchange(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = fmt.Fprintf(w, `{"got":%q,"host":%q}`, body, r.Host)
	}))
	t.Cleanup(srv.Close)
	var got []Exchange
	rec := &Recorder{Observe: func(ex Exchange) { got = append(got, ex) }}
	target := conformance.Target{BaseURL: srv.URL, HTTPClient: &http.Client{Transport: rec}}
	ctx := WithStep(context.Background(), "step-1")

	status, _, body, err := target.Post(ctx, "/api/v1/agent", []byte(`{"a":1}`))
	require.NoError(t, err)
	require.Equal(t, http.StatusCreated, status)
	assert.Contains(t, string(body), `"got":"{\"a\":1}"`, "the transport got the body the recorder read")
	require.Len(t, got, 1)
	ex := got[0]
	assert.Equal(t, 1, ex.Seq)
	assert.Equal(t, "step-1", ex.StepID)
	assert.Equal(t, http.MethodPost, ex.Method)
	assert.Equal(t, srv.URL+"/api/v1/agent", ex.URL)
	assert.Empty(t, ex.Host)
	assert.Equal(t, "application/json", ex.RequestHeader.Get("Content-Type"))
	assert.Equal(t, `{"a":1}`, string(ex.RequestBody))
	assert.Equal(t, http.StatusCreated, ex.Status)
	assert.Equal(t, "application/json", ex.ResponseHeader.Get("Content-Type"))
	assert.Equal(t, string(body), string(ex.ResponseBody), "the caller got the body the recorder read")
	assert.NoError(t, ex.Err)
	assert.False(t, ex.Started.IsZero())

	_, _, body, err = target.Fetch(ctx, "https://a.test/.well-known/jwks.json")
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Equal(t, 2, got[1].Seq)
	assert.Equal(t, "a.test", got[1].Host, "the Host header a fetch of a published document sets")
	assert.Equal(t, srv.URL+"/.well-known/jwks.json", got[1].URL)
	assert.Contains(t, string(body), `"host":"a.test"`)
	assert.Nil(t, got[1].RequestBody)

	_, _, _, err = target.Get(context.Background(), "/health")
	require.NoError(t, err)
	assert.Empty(t, got[2].StepID, "a request outside a step is attributed to none")
}

func TestRecorderRecordsTransportFailure(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	var got []Exchange
	rec := &Recorder{Observe: func(ex Exchange) { got = append(got, ex) }}
	target := conformance.Target{BaseURL: url, HTTPClient: &http.Client{Transport: rec}}

	_, _, _, err := target.Get(context.Background(), "/health")
	require.ErrorContains(t, err, "target_unreachable")
	require.Len(t, got, 1)
	assert.Equal(t, 1, got[0].Seq)
	assert.Error(t, got[0].Err)
	assert.Zero(t, got[0].Status)
}

func TestRecorderNoticesTheRegisteredAgent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/agent" {
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"a.test","domain":"a.test"}`))
			return
		}
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"domain":"b.test"}`))
	}))
	t.Cleanup(srv.Close)
	rec := &Recorder{}
	target := conformance.Target{BaseURL: srv.URL, HTTPClient: &http.Client{Transport: rec}}
	assert.Empty(t, rec.Agent())
	_, _, _, err := target.Post(context.Background(), "/api/v1/agent", []byte(`{}`))
	require.NoError(t, err)
	assert.Equal(t, "a.test", rec.Agent())
	_, _, _, err = target.Post(context.Background(), "/api/v1/agent/b.test/record", []byte(`{}`))
	require.NoError(t, err)
	assert.Equal(t, "a.test", rec.Agent(), "only a 201 to the registration route names an agent")
}
