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
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Exchange is one request a step sent and what the target answered.
type Exchange struct {
	// Seq numbers the exchanges of the run from 1, in the order sent.
	Seq int
	// StepID is the godog step that sent the request, "" when none did.
	StepID string
	Method string
	URL    string
	// Host is the Host header when the request set one apart from the
	// URL's, as Target.Fetch does for a published document.
	Host           string
	RequestHeader  http.Header
	RequestBody    []byte
	Status         int
	ResponseHeader http.Header
	ResponseBody   []byte
	// Err is the transport failure when there was no response.
	Err      error
	Started  time.Time
	Duration time.Duration
}

// stepKey is the context key the step's ID travels under.
type stepKey struct{}

// WithStep returns a context carrying the step's ID, so a request made
// with it is attributed to that step.
func WithStep(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, stepKey{}, id)
}

// StepFrom returns the step ID in the context, or "".
func StepFrom(ctx context.Context) string {
	id, _ := ctx.Value(stepKey{}).(string)
	return id
}

// Recorder is an http.RoundTripper that records every exchange and hands
// it to Observe, attributed to the step in the request's context. It
// reads each body whole and gives the transport and the caller a copy,
// and notices the agent each successful registration creates.
type Recorder struct {
	// Next sends the request. Nil means http.DefaultTransport.
	Next http.RoundTripper
	// Observe receives each exchange after the response has been read,
	// on the goroutine that sent the request. Nil drops them.
	Observe func(Exchange)

	mu    sync.Mutex
	seq   int
	agent string
}

// Agent is the name the last successful registration gave its agent, ""
// before any.
func (r *Recorder) Agent() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.agent
}

// RoundTrip implements http.RoundTripper.
func (r *Recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	ex := Exchange{StepID: StepFrom(req.Context()), Method: req.Method, URL: req.URL.String(), RequestHeader: req.Header.Clone(), Started: time.Now()}
	if req.Host != "" && req.Host != req.URL.Host {
		ex.Host = req.Host
	}
	if req.Body != nil && req.Body != http.NoBody {
		body, err := io.ReadAll(req.Body)
		_ = req.Body.Close()
		if err != nil {
			return nil, err
		}
		ex.RequestBody = body
		req = req.Clone(req.Context())
		req.Body = io.NopCloser(bytes.NewReader(body))
	}
	next := r.Next
	if next == nil {
		next = http.DefaultTransport
	}
	resp, err := next.RoundTrip(req)
	ex.Duration = time.Since(ex.Started)
	if err != nil {
		ex.Err = err
		r.record(ex)
		return nil, err
	}
	ex.Status = resp.StatusCode
	ex.ResponseHeader = resp.Header.Clone()
	body, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	ex.ResponseBody = body
	ex.Err = readErr
	resp.Body = io.NopCloser(bytes.NewReader(body))
	r.record(ex)
	return resp, nil
}

func (r *Recorder) record(ex Exchange) {
	r.mu.Lock()
	r.seq++
	ex.Seq = r.seq
	if agent := registeredAgent(ex); agent != "" {
		r.agent = agent
	}
	observe := r.Observe
	r.mu.Unlock()
	if observe != nil {
		observe(ex)
	}
}

// registeredAgent returns the name a 201 to the registration route gave
// the agent, "" for any other exchange.
func registeredAgent(ex Exchange) string {
	u, err := url.Parse(ex.URL)
	if err != nil || ex.Method != http.MethodPost || ex.Status != http.StatusCreated || !strings.HasSuffix(strings.TrimRight(u.Path, "/"), "/api/v1/agent") {
		return ""
	}
	var body struct {
		Domain string `json:"domain"`
	}
	_ = json.Unmarshal(ex.ResponseBody, &body)
	return body.Domain
}
