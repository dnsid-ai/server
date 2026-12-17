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

package config_test

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/config"
)

type secretConfig struct {
	User     string        `yaml:"user"`
	Password config.Secret `yaml:"password"`
}

func TestSecret(t *testing.T) {
	dir := t.TempDir()
	file := func(name, content string) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		return path
	}
	t.Setenv("DNSID_TEST_SECRET", "from-env")
	t.Setenv("DNSID_TEST_EMPTY", "")

	tests := []struct {
		name    string
		value   any
		want    string
		wantErr string
	}{
		{name: "a plain value", value: "plain", want: "plain"},
		{name: "a number", value: 5432, want: "5432"},
		{name: "a file", value: map[string]any{"file": file("pw", "from-file")}, want: "from-file"},
		{name: "a file's trailing newline is trimmed", value: map[string]any{"file": file("nl", "from-file\n\n")}, want: "from-file\n"},
		{name: "a file's trailing CRLF is trimmed", value: map[string]any{"file": file("crlf", "from-file\r\n")}, want: "from-file"},
		{name: "a lone trailing CR is kept", value: map[string]any{"file": file("cr", "from-file\r")}, want: "from-file\r"},
		{name: "a variable", value: map[string]any{"env": "DNSID_TEST_SECRET"}, want: "from-env"},
		{name: "a variable set empty", value: map[string]any{"env": "DNSID_TEST_EMPTY"}, want: ""},
		{name: "an unset variable", value: map[string]any{"env": "DNSID_TEST_UNSET"}, wantErr: "environment variable DNSID_TEST_UNSET is not set"},
		{name: "a missing file", value: map[string]any{"file": filepath.Join(dir, "missing")}, wantErr: filepath.Join(dir, "missing")},
		{name: "both sources", value: map[string]any{"file": "/x", "env": "X"}, wantErr: "names both file and env"},
		{name: "neither source", value: map[string]any{}, wantErr: "names neither file nor env"},
		{name: "an unknown key", value: map[string]any{"evn": "X"}, wantErr: "field evn not found"},
		{name: "a sequence", value: []any{"x"}, wantErr: "a value, {file: PATH} or {env: NAME}"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var c secretConfig
			err := config.Plugin{Name: "fake", Config: map[string]any{"user": "u", "password": tt.value}}.Decode(&c)
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "fake block")
				assert.Contains(t, err.Error(), tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, c.Password.Reveal())
			assert.Equal(t, "u", c.User)
		})
	}
}

func TestSecretNeverPrinted(t *testing.T) {
	var c secretConfig
	require.NoError(t, config.Plugin{Name: "fake", Config: map[string]any{"password": "s3cret"}}.Decode(&c))
	require.Equal(t, "s3cret", c.Password.Reveal())
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d", "%t"} {
		for _, v := range []any{c, &c, c.Password} {
			got := fmt.Sprintf(verb, v)
			assert.NotContains(t, got, "s3cret", verb)
			assert.NotContains(t, got, fmt.Sprintf("%x", "s3cret"), verb)
		}
	}
	assert.Equal(t, "[secret]", c.Password.String())
}
