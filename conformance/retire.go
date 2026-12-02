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
	"net/url"
)

// The agent-retirement feature's steps: the runner retires the agent
// through the reference API. What it reads afterwards uses the revoke
// feature's steps.

// retirePath is the reference API's retire route for an agent.
func retirePath(fqdn string) string { return "/v2/agent/" + url.PathEscape(fqdn) + "/retire" }

// retire posts the retire route with no body.
func (w *world) retire(ctx context.Context) error {
	return w.postLifecycle(ctx, retirePath(w.agent.fqdn), "", nil)
}

// retirePreviousStream retires the agent's name naming the stream_id of
// the registration it replaced.
func (w *world) retirePreviousStream(ctx context.Context) error {
	stream, err := w.previousStream()
	if err != nil {
		return err
	}
	return w.postLifecycle(ctx, retirePath(w.agent.fqdn), stream, nil)
}

// hasRetired is the Given that retires the agent and keeps the answer.
func (w *world) hasRetired(ctx context.Context) error {
	if err := w.retire(ctx); err != nil {
		return err
	}
	return w.keepLifecycle()
}
