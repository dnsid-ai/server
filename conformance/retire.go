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
	"context"
	"encoding/json"
	"fmt"
	"net/url"
)

// The agent-retirement feature's steps: the runner retires the agent
// through the reference API. What it reads afterwards uses the revoke
// feature's steps.

// retirePath is the reference API's retire route for an agent.
func retirePath(fqdn string) string { return "/api/v1/agent/" + url.PathEscape(fqdn) + "/retire" }

// retire posts the retire route with the agent's id.
func (w *world) retire(ctx context.Context) error {
	return w.retireAs(ctx, w.agent.id)
}

// retireAs posts the retire route naming id as the agent_id.
func (w *world) retireAs(ctx context.Context, id string) error {
	data, err := json.Marshal(map[string]string{"agent_id": id})
	if err != nil {
		return fmt.Errorf("encoding the retire: %w", err)
	}
	path := retirePath(w.agent.domain)
	status, header, raw, err := TargetFrom(ctx).Post(ctx, path, data)
	return w.sent("POST "+path, status, header, raw, err)
}

// hasRetired is the Given that retires the agent and keeps the answer.
func (w *world) hasRetired(ctx context.Context) error {
	if err := w.retire(ctx); err != nil {
		return err
	}
	return w.keepLifecycle()
}
