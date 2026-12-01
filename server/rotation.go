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
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"

	"github.com/dnsid-ai/server/registry"
	"github.com/dnsid-ai/server/server/generated"
)

// PrepareKeyRotation answers GET /v2/agent/{fqdn}/prepare/key-rotation
// with the KEY_ROTATION entry the registry prepared, for the agent to sign
// with its current key and the new one; it stores nothing. A public_key
// that is not base64url JSON of a key the registry would register, the
// current key or the entity key is 400 invalid_public_key, a name it does
// not hold 404 not_found, and an agent that is not ACTIVE or a
// previous_key_id that is not its current key 409 wrong_state.
func (s *server) PrepareKeyRotation(ctx context.Context, req generated.PrepareKeyRotationRequestObject) (generated.PrepareKeyRotationResponseObject, error) {
	if s.deps.Registry == nil {
		return nil, errNoRegistry
	}
	invalidKey := func(err error) (generated.PrepareKeyRotationResponseObject, error) {
		return generated.PrepareKeyRotation400JSONResponse{BadRequestJSONResponse: generated.BadRequestJSONResponse(s.codes.body(keyInvalidPublicKey, err.Error()))}, nil
	}
	wrongState := func(message string) (generated.PrepareKeyRotationResponseObject, error) {
		return generated.PrepareKeyRotation409JSONResponse(s.codes.body(keyWrongState, message)), nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(req.Params.PublicKey)
	if err != nil {
		return invalidKey(fmt.Errorf("public_key is not base64url without padding: %w", err))
	}
	key, err := registry.ParseOperationalKey(raw)
	if err != nil {
		return invalidKey(err)
	}
	entry, err := s.deps.Registry.PrepareKeyRotation(ctx, req.Fqdn, req.Params.PreviousKeyId, key)
	var transition *registry.TransitionError
	switch {
	case err == nil:
		return rotationEntry(entry), nil
	case errors.Is(err, registry.ErrAgentNotFound), errors.Is(err, registry.ErrInvalidDomain):
		return generated.PrepareKeyRotation404JSONResponse{NotFoundJSONResponse: s.noAgent(req.Fqdn)}, nil
	case errors.As(err, &transition):
		return wrongState(fmt.Sprintf("the agent is %s; only an ACTIVE agent rotates its key", transition.From))
	case errors.Is(err, registry.ErrStaleKey):
		return wrongState(err.Error())
	case errors.Is(err, registry.ErrInvalidOperationalKey):
		return invalidKey(err)
	default:
		return nil, err
	}
}

// rotationEntry is the KEY_ROTATION entry PrepareKeyRotation answers.
type rotationEntry []byte

func (e rotationEntry) VisitPrepareKeyRotationResponse(w http.ResponseWriter) error {
	return writePreparedEntry(w, e)
}
