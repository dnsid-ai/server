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
	"errors"
	"fmt"
	"net/http"
	"time"
)

// registerAgain registers the agent's domain with a fresh key. A 201
// makes the new agent the one the scenario plays, keeping the old one as
// previous; any other answer leaves the agent as it was. With wait set, a
// 409 is retried for as long as readStatusUntilHead waits, since a closed
// agent's name frees once its closing entry is finished.
func (w *world) registerAgain(ctx context.Context, wait string) error {
	if w.agent == nil || w.agent.fqdn == "" {
		return errors.New("no agent is registered yet to register its domain again")
	}
	next := newAgent()
	next.noKID = w.agent.noKID
	body, err := next.registerBody()
	if err != nil {
		return err
	}
	body["fqdn"] = w.agent.fqdn
	data, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("encoding the registration: %w", err)
	}
	what := "POST " + registerPath + " with fqdn " + w.agent.fqdn
	deadline := time.Now().Add(headWithin)
	for {
		status, header, raw, err := TargetFrom(ctx).Post(ctx, registerPath, data)
		if err := w.sent(what, status, header, raw, err); err != nil {
			return err
		}
		if status != http.StatusConflict || wait == "" || time.Now().After(deadline) {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(headPoll):
		}
	}
	if w.status == http.StatusCreated {
		w.previous, w.agent = w.agent, next
		w.keepRegistration()
		thumbprint, err := next.thumbprint()
		if err != nil {
			return err
		}
		w.operational = thumbprint
	}
	return nil
}

// namesAnotherStream checks that the registration that replaced the
// previous agent answered a stream_id and a record.lr, and not the
// previous one's.
func (w *world) namesAnotherStream() error {
	if w.previous == nil {
		return errors.New("no registration replaced an agent: the scenario registers its domain again first")
	}
	if w.agent.logRef == "" || w.agent.streamID == "" {
		return fmt.Errorf("%s returned no record.lr or no stream_id", w.what)
	}
	if w.agent.logRef == w.previous.logRef || w.agent.streamID == w.previous.streamID {
		return fmt.Errorf("%s returned stream_id %q and record.lr %q, the previous registration's stream", w.what, w.agent.streamID, w.agent.logRef)
	}
	return nil
}
