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

package anonymous

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/server"
)

func TestAnonymous(t *testing.T) {
	p, err := Anonymous{}.Authenticate(httptest.NewRequest(http.MethodGet, "/v2/agent", nil))
	require.NoError(t, err)
	assert.Equal(t, &server.Principal{Name: "anonymous", Role: server.RoleAdmin}, p)

	var logs bytes.Buffer
	Anonymous{}.ApplyLogger(slog.New(slog.NewTextHandler(&logs, nil)))
	assert.Contains(t, logs.String(), "level=WARN")
	assert.Contains(t, logs.String(), "every request under /v2 or to /metrics is accepted")
}
