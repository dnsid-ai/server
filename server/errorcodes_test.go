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
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/components/tlog/tessera"
	"github.com/dnsid-ai/server/server/generated"
)

// TestValidationCode: each status the validator suggests answers its
// status text in snake case, and its 500 answers internal.
func TestValidationCode(t *testing.T) {
	for status, code := range map[int]string{
		http.StatusBadRequest:          "bad_request",
		http.StatusUnauthorized:        "unauthorized",
		http.StatusNotFound:            "not_found",
		http.StatusMethodNotAllowed:    "method_not_allowed",
		http.StatusInternalServerError: "internal",
	} {
		assert.Equal(t, code, string(validationCode(status)), status)
	}
}

// textLogger is a text logger without times and the buffer it writes.
func textLogger() (*slog.Logger, *bytes.Buffer) {
	var buf bytes.Buffer
	return slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
		if len(groups) == 0 && a.Key == slog.TimeKey {
			return slog.Attr{}
		}
		return a
	}})), &buf
}

// brokenCheckpoint is a log whose checkpoint cannot be read.
type brokenCheckpoint struct{ *tessera.Log }

var errCheckpoint = errors.New("the checkpoint cannot be read")

func (brokenCheckpoint) Checkpoint(context.Context) ([]byte, error) { return nil, errCheckpoint }

// TestResponseErrorLogs: a 500 answers the body it always has and logs
// one line with the request and the cause.
func TestResponseErrorLogs(t *testing.T) {
	logger, logs := textLogger()
	h := New(Deps{Authenticator: anonymous, TransparencyLog: brokenCheckpoint{openTLog(t)}, Logger: logger})
	resp, body := read(t, h, http.MethodGet, "/tlog/checkpoint")
	require.Equal(t, http.StatusInternalServerError, resp.StatusCode)
	assert.Equal(t, generated.ErrorResponse{Error: "internal", Message: "internal error"}, errorBody(t, body))
	assert.Equal(t, `level=ERROR msg="request failed" method=GET path=/tlog/checkpoint status=500 error="the checkpoint cannot be read"`+"\n", logs.String())
}
