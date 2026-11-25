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
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/components/tlog/tessera"
	"github.com/dnsid-ai/server/server/generated"
)

// legacyCodes is the legacy profile.
func legacyCodes(t *testing.T) ErrorCodes {
	t.Helper()
	codes, missing, err := LoadErrorCodes(ErrorCodesLegacy)
	require.NoError(t, err)
	require.Empty(t, missing)
	return codes
}

// TestBuiltinProfilesComplete: every shipped profile names exactly the
// keys, each with its own non-empty error code.
func TestBuiltinProfilesComplete(t *testing.T) {
	entries, err := builtinProfiles.ReadDir("errorcodes")
	require.NoError(t, err)
	require.Len(t, entries, 2, "a new profile joins the builtin names and this test")
	for _, name := range []string{ErrorCodesDefault, ErrorCodesLegacy} {
		data, err := builtinProfiles.ReadFile("errorcodes/" + name + ".yaml")
		require.NoError(t, err)
		m, err := decodeProfile(data)
		require.NoError(t, err, name)
		assert.ElementsMatch(t, errorKeys, slices.Collect(maps.Keys(m)), name)
		assert.NoError(t, distinctCodes(m), name)
	}
}

// TestDefaultProfile pins the default profile to the codes the server
// has always answered.
func TestDefaultProfile(t *testing.T) {
	want := map[errorKey]string{
		"self_managed_disabled":    "self_managed_disabled",
		"invalid_domain":           "invalid_domain",
		"domain_outside_zone":      "domain_outside_zone",
		"domain_reserved":          "domain_reserved",
		"apex_needs_address":       "apex_needs_address",
		"invalid_public_key":       "invalid_public_key",
		"invalid_capabilities_url": "invalid_capabilities_url",
		"agent_exists":             "agent_exists",
		"not_found":                "not_found",
		"method_not_allowed":       "method_not_allowed",
		"bad_request":              "bad_request",
		"invalid_cursor":           "invalid_cursor",
		"signing_kid_empty":        "signing_kid_empty",
		"signing_kid_mismatch":     "signing_kid_mismatch",
		"wrong_state":              "wrong_state",
		"wrong_agent":              "wrong_agent",
		"invalid_entry":            "invalid_entry",
		"preparation_mismatch":     "preparation_mismatch",
		"signature_invalid":        "signature_invalid",
		"entry_busy":               "submission_busy",
		"tlog_unavailable":         "tlog_unavailable",
		"unauthorized":             "unauthorized",
		"internal":                 "internal",
		"internal_server_error":    "internal_server_error",
		"not_implemented":          "not_implemented",
		"request_too_large":        "request_too_large",
	}
	assert.Equal(t, want, defaultCodes)
	codes, missing, err := LoadErrorCodes(ErrorCodesDefault)
	require.NoError(t, err)
	assert.Empty(t, missing)
	assert.Equal(t, want, codes.codes)
	for k, code := range want {
		assert.Equal(t, code, ErrorCodes{}.code(k), "the zero value is the default profile")
	}
}

// TestLegacyProfile: legacy is the default profile with dnsid-go's
// spelling of four codes.
func TestLegacyProfile(t *testing.T) {
	legacy := legacyCodes(t)
	differ := map[errorKey]string{}
	for _, k := range errorKeys {
		if legacy.code(k) != defaultCodes[k] {
			differ[k] = legacy.code(k)
		}
	}
	assert.Equal(t, map[errorKey]string{
		keyInvalidEntry:        "TLOG_INVALID_ENTRY",
		keyPreparationMismatch: "TLOG_PREPARATION_MISMATCH",
		keyEntryBusy:           "TLOG_SUBMISSION_BUSY",
	}, differ)
}

func TestLoadErrorCodesFile(t *testing.T) {
	write := func(t *testing.T, doc string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "codes.yaml")
		require.NoError(t, os.WriteFile(path, []byte(doc), 0o600))
		return path
	}
	full, err := builtinProfiles.ReadFile("errorcodes/legacy.yaml")
	require.NoError(t, err)

	t.Run("every key", func(t *testing.T) {
		codes, missing, err := LoadErrorCodes(write(t, string(full)))
		require.NoError(t, err)
		assert.Empty(t, missing)
		assert.Equal(t, legacyCodes(t), codes)
	})
	t.Run("missing keys take the default", func(t *testing.T) {
		codes, missing, err := LoadErrorCodes(write(t, "entry_busy: BUSY\n"))
		require.NoError(t, err)
		assert.Len(t, missing, len(errorKeys)-1)
		assert.NotContains(t, missing, "entry_busy")
		assert.Equal(t, "BUSY", codes.code(keyEntryBusy))
		assert.Equal(t, "tlog_unavailable", codes.code(keyTLogUnavailable))
	})
	t.Run("two keys missing", func(t *testing.T) {
		var doc []byte
		for _, k := range errorKeys {
			if k != keyInvalidCursor && k != keyWrongAgent {
				doc = append(doc, string(k)+": X_"+string(k)+"\n"...)
			}
		}
		codes, missing, err := LoadErrorCodes(write(t, string(doc)))
		require.NoError(t, err)
		assert.Equal(t, []string{"invalid_cursor", "wrong_agent"}, missing)
		assert.Equal(t, "invalid_cursor", codes.code(keyInvalidCursor))
		assert.Equal(t, "wrong_agent", codes.code(keyWrongAgent))
		assert.Equal(t, "X_not_found", codes.code(keyNotFound))
	})
	t.Run("an empty file is the default", func(t *testing.T) {
		codes, missing, err := LoadErrorCodes(write(t, ""))
		require.NoError(t, err)
		assert.Len(t, missing, len(errorKeys))
		assert.Equal(t, defaultCodes, codes.codes)
	})

	refused := map[string]struct{ doc, err string }{
		"an unknown key":                    {"entry_busy: BUSY\nsubmission_busy: X\n", `unknown key "submission_busy"`},
		"an empty code":                     {"entry_busy: ''\n", `empty error code for "entry_busy"`},
		"a null code":                       {"entry_busy:\n", `empty error code for "entry_busy"`},
		"a duplicate":                       {"entry_busy: X\ntlog_unavailable: X\n", `keys "entry_busy" and "tlog_unavailable" both map to error code "X"`},
		"a collision with a defaulted code": {"entry_busy: not_found\n", `keys "not_found" and "entry_busy" both map to error code "not_found"`},
		"not a map":                         {"- entry_busy\n", "cannot unmarshal"},
	}
	for name, tc := range refused {
		t.Run(name, func(t *testing.T) {
			path := write(t, tc.doc)
			_, _, err := LoadErrorCodes(path)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.err)
			assert.Contains(t, err.Error(), path)
		})
	}
	t.Run("a path that does not exist", func(t *testing.T) {
		_, _, err := LoadErrorCodes(filepath.Join(t.TempDir(), "absent.yaml"))
		assert.ErrorIs(t, err, os.ErrNotExist)
	})
	t.Run("an empty setting is the default", func(t *testing.T) {
		codes, missing, err := LoadErrorCodes("")
		require.NoError(t, err)
		assert.Empty(t, missing)
		assert.Equal(t, defaultCodes, codes.codes)
	})
}

// TestValidationKey: each status the validator suggests answers the
// code it was spelt from before the table, the status text in snake case.
func TestValidationKey(t *testing.T) {
	for status, code := range map[int]string{
		http.StatusBadRequest:          "bad_request",
		http.StatusUnauthorized:        "unauthorized",
		http.StatusNotFound:            "not_found",
		http.StatusMethodNotAllowed:    "method_not_allowed",
		http.StatusInternalServerError: "internal_server_error",
	} {
		assert.Equal(t, code, ErrorCodes{}.code(validationKey(status)), status)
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
