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

package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestBodyLimit sends bodies to a contract route without the contract
// check, since the document does not declare 413. TestServeWithAnonymousFile
// sends one chunked over the wire.
func TestBodyLimit(t *testing.T) {
	r, _ := newRegistry(t, "agents.example.test", "example.test")
	h := New(Deps{Authenticator: anonymous, Registry: r, MaxRequestBytes: 64})
	post := func(body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, revokePath, strings.NewReader(body)))
		return rec
	}

	over := post(`{"reason":"` + strings.Repeat("a", 64) + `"}`)
	assert.Equal(t, http.StatusRequestEntityTooLarge, over.Code)
	got := errorBody(t, over.Body.Bytes())
	assert.Equal(t, "request_too_large", got.Error)
	assert.Equal(t, "the request body is larger than 64 bytes", got.Message)

	assert.Equal(t, http.StatusNotFound, post(`{"reason":"cessationOfOperation"}`).Code, "a body under the limit reaches the handler")
}
