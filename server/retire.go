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
	"context"
	"fmt"
	"net/http"

	"github.com/dnsid-ai/server/server/generated"
)

// RetireAgent answers POST /api/v1/agent/{fqdn}/retire: an ACTIVE agent
// is RETIRED, its records withdrawn and its operational key still served,
// and a RETIREMENT entry appended to the log after the state. It answers
// 200 with the agent's status, and a status_note while the entry is
// pending; retiring again answers the same. The validator has checked the
// body. An agent_id that is not the agent is 409 wrong_agent; an agent
// that is not ACTIVE is 409 wrong_state; the other refusals are as on the
// revoke route.
func (s *server) RetireAgent(ctx context.Context, req generated.RetireAgentRequestObject) (generated.RetireAgentResponseObject, error) {
	if s.deps.Registry == nil {
		return nil, errNoRegistry
	}
	agent, err := s.deps.Registry.Get(ctx, req.Fqdn)
	if err != nil {
		return s.refuseRetire(err, req.Fqdn)
	}
	if req.Body.AgentId != agent.FQDN {
		return generated.RetireAgent409JSONResponse{WrongStateJSONResponse: generated.WrongStateJSONResponse(s.codes.body(keyWrongAgent,
			fmt.Sprintf("agent_id %q is not the agent at %s", req.Body.AgentId, agent.FQDN)))}, nil
	}
	agent, pending, err := s.deps.Registry.Retire(ctx, req.Fqdn)
	if err != nil {
		return s.refuseRetire(err, req.Fqdn)
	}
	return generated.RetireAgent200JSONResponse(lifecycleResponse(agent, pending)), nil
}

// refuseRetire answers a refused retire as refuseLifecycle maps it.
func (s *server) refuseRetire(err error, fqdn string) (generated.RetireAgentResponseObject, error) {
	refused, err := s.refuseLifecycle(err, fqdn, "retire")
	if err != nil {
		return nil, err
	}
	return retireRefusal{refused}, nil
}

// retireRefusal answers a refused retire with the revoke route's answer:
// the two routes declare the same statuses and bodies.
type retireRefusal struct {
	generated.RevokeAgentResponseObject
}

func (c retireRefusal) VisitRetireAgentResponse(w http.ResponseWriter) error {
	return c.VisitRevokeAgentResponse(w)
}
