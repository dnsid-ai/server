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
	"cmp"
	"context"
	"embed"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/dnsid-ai/server/server/generated"
)

// errorKey is the stable identifier of a kind of refusal. A handler names
// the key; the error code a client sees for it comes from the profile.
type errorKey string

// The keys, one per error code. docs/configuration.md lists each with its
// status and the refusal it answers.
const (
	keySelfManagedDisabled errorKey = "self_managed_disabled"
	keyInvalidDomain       errorKey = "invalid_domain"
	keyDomainOutsideZone   errorKey = "domain_outside_zone"
	keyDomainReserved      errorKey = "domain_reserved"
	keyApexNeedsAddress    errorKey = "apex_needs_address"
	keyInvalidPublicKey    errorKey = "invalid_public_key"
	keyInvalidCapabilities errorKey = "invalid_capabilities_url"
	keyAgentExists         errorKey = "agent_exists"
	keyNotFound            errorKey = "not_found"
	keyMethodNotAllowed    errorKey = "method_not_allowed"
	keyBadRequest          errorKey = "bad_request"
	keyInvalidCursor       errorKey = "invalid_cursor"
	keySigningKidEmpty     errorKey = "signing_kid_empty"
	keySigningKidMismatch  errorKey = "signing_kid_mismatch"
	keyWrongState          errorKey = "wrong_state"
	keyWrongAgent          errorKey = "wrong_agent"
	keyInvalidEntry        errorKey = "invalid_entry"
	keyPreparationMismatch errorKey = "preparation_mismatch"
	keySignatureInvalid    errorKey = "signature_invalid"
	keyEntryBusy           errorKey = "entry_busy"
	keyTLogUnavailable     errorKey = "tlog_unavailable"
	keyUnauthorized        errorKey = "unauthorized"
	keyInternal            errorKey = "internal"
	keyInternalServerError errorKey = "internal_server_error"
	keyNotImplemented      errorKey = "not_implemented"
	keyRequestTooLarge     errorKey = "request_too_large"
)

// errorKeys is every key, in the order the documentation lists them.
var errorKeys = []errorKey{
	keySelfManagedDisabled, keyInvalidDomain, keyDomainOutsideZone, keyDomainReserved,
	keyApexNeedsAddress, keyInvalidPublicKey, keyInvalidCapabilities, keyAgentExists,
	keyNotFound, keyMethodNotAllowed, keyBadRequest, keyInvalidCursor,
	keySigningKidEmpty, keySigningKidMismatch, keyWrongState, keyWrongAgent,
	keyInvalidEntry, keyPreparationMismatch, keySignatureInvalid,
	keyEntryBusy, keyTLogUnavailable, keyUnauthorized,
	keyInternal, keyInternalServerError, keyNotImplemented,
	keyRequestTooLarge,
}

// The built-in error code profiles an error_codes setting can name.
// ErrorCodesLegacy spells the three codes dnsid-go v0.40.0 classifies a
// submission by as it does.
const (
	ErrorCodesDefault = "default"
	ErrorCodesLegacy  = "legacy"
)

//go:embed errorcodes/*.yaml
var builtinProfiles embed.FS

// defaultCodes is the default profile, what the zero ErrorCodes answers.
var defaultCodes = mustBuiltin(ErrorCodesDefault)

// ErrorCodes is an error code profile: the error code the server answers
// for each key. The zero value is the default profile.
type ErrorCodes struct {
	codes  map[errorKey]string
	logger *slog.Logger
}

// LoadErrorCodes returns the profile setting names: a built-in profile, or
// otherwise the path of a YAML file mapping keys to error codes. It returns
// an error for an unknown key, an empty error code, or two keys with the
// same error code; missing lists the keys the file leaves out, which take
// the default profile's code.
func LoadErrorCodes(setting string) (codes ErrorCodes, missing []string, err error) {
	data, err := readProfile(setting)
	if err != nil {
		return ErrorCodes{}, nil, err
	}
	m, err := decodeProfile(data)
	if err != nil {
		return ErrorCodes{}, nil, fmt.Errorf("error_codes %s: %w", setting, err)
	}
	for _, k := range errorKeys {
		if _, ok := m[k]; !ok {
			missing = append(missing, string(k))
			m[k] = defaultCodes[k]
		}
	}
	if err := distinctCodes(m); err != nil {
		return ErrorCodes{}, nil, fmt.Errorf("error_codes %s: %w", setting, err)
	}
	return ErrorCodes{codes: m}, missing, nil
}

// readProfile returns the embedded profile setting names, or the file at
// that path. An empty setting is the default profile.
func readProfile(setting string) ([]byte, error) {
	switch setting = cmp.Or(setting, ErrorCodesDefault); setting {
	case ErrorCodesDefault, ErrorCodesLegacy:
		return builtinProfiles.ReadFile("errorcodes/" + setting + ".yaml")
	}
	data, err := os.ReadFile(setting)
	if err != nil {
		return nil, fmt.Errorf("error_codes: %w", err)
	}
	return data, nil
}

// decodeProfile reads a profile and refuses an unknown key and an empty
// error code, naming each.
func decodeProfile(data []byte) (map[errorKey]string, error) {
	var raw map[string]string
	if err := yaml.NewDecoder(bytes.NewReader(data)).Decode(&raw); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	var unknown, empty []string
	m := make(map[errorKey]string, len(errorKeys))
	for k, code := range raw {
		switch {
		case !slices.Contains(errorKeys, errorKey(k)):
			unknown = append(unknown, k)
		case code == "":
			empty = append(empty, k)
		default:
			m[errorKey(k)] = code
		}
	}
	slices.Sort(unknown)
	slices.Sort(empty)
	switch {
	case len(unknown) > 0:
		return nil, fmt.Errorf("unknown key %s", strings.Join(quoted(unknown), ", "))
	case len(empty) > 0:
		return nil, fmt.Errorf("empty error code for %s", strings.Join(quoted(empty), ", "))
	}
	return m, nil
}

// distinctCodes refuses two keys that map to the same error code, since a
// client could not tell the two refusals apart.
func distinctCodes(m map[errorKey]string) error {
	seen := make(map[string]errorKey, len(m))
	for _, k := range errorKeys {
		if other, ok := seen[m[k]]; ok {
			return fmt.Errorf("keys %q and %q both map to error code %q", other, k, m[k])
		}
		seen[m[k]] = k
	}
	return nil
}

// mustBuiltin returns the embedded profile name as written, and panics if
// it does not decode, which only a broken embedded file can cause.
func mustBuiltin(name string) map[errorKey]string {
	data, err := builtinProfiles.ReadFile("errorcodes/" + name + ".yaml")
	if err == nil {
		m, decodeErr := decodeProfile(data)
		if decodeErr == nil {
			return m
		}
		err = decodeErr
	}
	panic(fmt.Sprintf("server: embedded error code profile %s: %v", name, err))
}

func quoted(s []string) []string {
	q := make([]string, len(s))
	for i, v := range s {
		q[i] = fmt.Sprintf("%q", v)
	}
	return q
}

// code returns the error code for k.
func (c ErrorCodes) code(k errorKey) string {
	if c.codes == nil {
		return defaultCodes[k]
	}
	return c.codes[k]
}

// body is the error body for k with message.
func (c ErrorCodes) body(k errorKey, message string) generated.ErrorResponse {
	return generated.ErrorResponse{Error: c.code(k), Message: message}
}

// requestError answers a request whose parameters the generated wrapper
// could not bind or whose body the generated adapter could not decode.
func (c ErrorCodes) requestError(w http.ResponseWriter, _ *http.Request, err error) {
	writeJSON(w, http.StatusBadRequest, c.body(keyBadRequest, err.Error()))
}

// responseError answers a request whose handler returned an error or
// whose response could not be written, and logs the error.
func (c ErrorCodes) responseError(w http.ResponseWriter, r *http.Request, err error) {
	c.logFailure(r, http.StatusInternalServerError, err)
	writeJSON(w, http.StatusInternalServerError, c.body(keyInternal, "internal error"))
}

// logFailure writes one line for a request answered status because of
// err, unless err is a cancelled context.
func (c ErrorCodes) logFailure(r *http.Request, status int, err error) {
	if errors.Is(err, context.Canceled) {
		return
	}
	c.logger.ErrorContext(r.Context(), "request failed", "method", r.Method, "path", r.URL.Path, "status", status, "error", err)
}
