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
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dnsid-ai/server/config"
)

func TestParse(t *testing.T) {
	tests := []struct {
		name    string
		doc     string
		want    config.File
		wantErr string
	}{
		{
			name: "a zone alone takes the defaults",
			doc:  "zone: agents.example.test\n",
			want: config.File{Listen: config.DefaultListen, DataDir: config.DefaultDataDir, Zone: "agents.example.test", Entity: "agents.example.test", ErrorCodes: config.DefaultErrorCodes},
		},
		{
			name:    "empty document lacks a zone",
			doc:     "",
			wantErr: "zone is required",
		},
		{
			name:    "a file without a zone is refused",
			doc:     "listen: :8080\nstore:\n  name: sqlite\n",
			wantErr: "zone is required",
		},
		{
			name: "every field",
			doc: `
listen: 127.0.0.1:9090
data: /srv/dnsid
zone: agents.example.test
entity: example.test
external_url: https://registry.example.test
error_codes: /srv/dnsid/error-codes.yaml
store:
  name: sqlite
  config:
    path: /srv/dnsid/registry.db
    busy_timeout: 5
auth:
  name: anonymous
signer:
  name: file
  config:
    path: /srv/dnsid/entity.jwk
tlog:
  name: tessera
  config:
    dir: /srv/dnsid/log
    scope: testnet
events:
  name: none
`,
			want: config.File{
				Listen:      "127.0.0.1:9090",
				DataDir:     "/srv/dnsid",
				Zone:        "agents.example.test",
				Entity:      "example.test",
				ExternalURL: "https://registry.example.test",
				ErrorCodes:  "/srv/dnsid/error-codes.yaml",
				Store: config.Plugin{
					Name:   "sqlite",
					Config: map[string]any{"path": "/srv/dnsid/registry.db", "busy_timeout": 5},
				},
				Auth:   config.Plugin{Name: "anonymous"},
				Signer: config.Plugin{Name: "file", Config: map[string]any{"path": "/srv/dnsid/entity.jwk"}},
				TLog:   config.Plugin{Name: "tessera", Config: map[string]any{"dir": "/srv/dnsid/log", "scope": "testnet"}},
				Events: config.Plugin{Name: "none"},
			},
		},
		{
			name: "the external URL is a string the loader does not check",
			doc:  "zone: agents.example.test\nexternal_url: not a url\n",
			want: config.File{Listen: config.DefaultListen, DataDir: config.DefaultDataDir, Zone: "agents.example.test", Entity: "agents.example.test", ErrorCodes: config.DefaultErrorCodes, ExternalURL: "not a url"},
		},
		{
			name: "the zone cache TTL is a duration",
			doc:  "zone: agents.example.test\nzone_cache_ttl: 5s\n",
			want: config.File{Listen: config.DefaultListen, DataDir: config.DefaultDataDir, Zone: "agents.example.test", Entity: "agents.example.test", ErrorCodes: config.DefaultErrorCodes, ZoneCacheTTL: 5 * time.Second},
		},
		{
			name: "the dns block",
			doc: `
zone: agents.example.test
dns:
  name: memory
  config:
    zones: [other.example.test, third.example.test]
`,
			want: config.File{
				Listen:     config.DefaultListen,
				DataDir:    config.DefaultDataDir,
				Zone:       "agents.example.test",
				Entity:     "agents.example.test",
				ErrorCodes: config.DefaultErrorCodes,
				DNS: config.Plugin{
					Name:   "memory",
					Config: map[string]any{"zones": []any{"other.example.test", "third.example.test"}},
				},
			},
		},
		{
			name:    "the log scope is the plugin's, not the file's",
			doc:     "zone: agents.example.test\nlog_scope: testnet\n",
			wantErr: "field log_scope not found",
		},
		{
			name: "the tlog block",
			doc: `
zone: agents.example.test
tlog:
  name: tessera
  config:
    key: /srv/keys/log.key
    witness_key: /srv/keys/log-witness.key
`,
			want: config.File{
				Listen:     config.DefaultListen,
				DataDir:    config.DefaultDataDir,
				Zone:       "agents.example.test",
				Entity:     "agents.example.test",
				ErrorCodes: config.DefaultErrorCodes,
				TLog: config.Plugin{
					Name:   "tessera",
					Config: map[string]any{"key": "/srv/keys/log.key", "witness_key": "/srv/keys/log-witness.key"},
				},
			},
		},
		{
			name: "the resume interval is a top-level duration",
			doc:  "zone: agents.example.test\nresume_interval: 30s\n",
			want: config.File{Listen: config.DefaultListen, DataDir: config.DefaultDataDir, Zone: "agents.example.test", Entity: "agents.example.test", ErrorCodes: config.DefaultErrorCodes, ResumeInterval: 30 * time.Second},
		},
		{
			name: "error codes name a built-in profile",
			doc:  "zone: agents.example.test\nerror_codes: legacy\n",
			want: config.File{Listen: config.DefaultListen, DataDir: config.DefaultDataDir, Zone: "agents.example.test", Entity: "agents.example.test", ErrorCodes: "legacy"},
		},
		{
			name:    "a resume interval that is not a duration is refused",
			doc:     "zone: agents.example.test\nresume_interval: soon\n",
			wantErr: "cannot unmarshal !!str `soon` into time.Duration",
		},
		{
			name:    "a negative resume interval is refused",
			doc:     "zone: agents.example.test\nresume_interval: -1s\n",
			wantErr: "resume_interval -1s is negative",
		},
		{
			name: "max_request_bytes sets the request size",
			doc:  "zone: agents.example.test\nmax_request_bytes: 65536\n",
			want: config.File{Listen: config.DefaultListen, DataDir: config.DefaultDataDir, Zone: "agents.example.test", Entity: "agents.example.test", ErrorCodes: config.DefaultErrorCodes, MaxRequestBytes: 65536},
		},
		{
			name:    "a negative request size is refused",
			doc:     "zone: agents.example.test\nmax_request_bytes: -1\n",
			wantErr: "max_request_bytes -1 is negative",
		},
		{
			name:    "the resume interval is not a key of the tlog block",
			doc:     "zone: agents.example.test\ntlog:\n  name: tessera\n  resume_interval: 30s\n",
			wantErr: "field resume_interval not found",
		},
		{
			name:    "an unknown key under the tlog block is refused",
			doc:     "zone: agents.example.test\ntlog:\n  dir: /srv/log\n",
			wantErr: "field dir not found",
		},
		{
			name:    "an unknown key under the dns block is refused",
			doc:     "zone: agents.example.test\ndns:\n  listen: 127.0.0.1:5353\n",
			wantErr: "field listen not found",
		},
		{
			name: "no auth block leaves the part unselected",
			doc:  "zone: agents.example.test\nstore:\n  name: sqlite\n",
			want: config.File{Listen: config.DefaultListen, DataDir: config.DefaultDataDir, Zone: "agents.example.test", Entity: "agents.example.test", ErrorCodes: config.DefaultErrorCodes, Store: config.Plugin{Name: "sqlite"}},
		},
		{
			name: "a block with a name only",
			doc:  "zone: agents.example.test\nstore:\n  name: sqlite\n",
			want: config.File{Listen: config.DefaultListen, DataDir: config.DefaultDataDir, Zone: "agents.example.test", Entity: "agents.example.test", ErrorCodes: config.DefaultErrorCodes, Store: config.Plugin{Name: "sqlite"}},
		},
		{
			name:    "an unknown top-level field is refused",
			doc:     "listen: :8080\nstor:\n  name: sqlite\n",
			wantErr: "field stor not found",
		},
		{
			name:    "a misspelt external_url is refused",
			doc:     "zone: agents.example.test\nexternal-url: https://registry.example.test\n",
			wantErr: "field external-url not found",
		},
		{
			name:    "a misspelt signer block is refused",
			doc:     "zone: agents.example.test\nsigners:\n  name: file\n",
			wantErr: "field signers not found",
		},
		{
			name:    "an unknown key under a block is refused",
			doc:     "auth:\n  plugin: anonymous\n",
			wantErr: "field plugin not found",
		},
		{
			name:    "malformed YAML is refused",
			doc:     "listen: [",
			wantErr: "yaml",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := config.Parse(strings.NewReader(tt.doc))
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, *got)
		})
	}
}

func TestLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsid.yaml")
	require.NoError(t, os.WriteFile(path, []byte("data: /var/dnsid\nzone: agents.example.test\nstore:\n  name: sqlite\n"), 0o600))

	got, err := config.Load(path)
	require.NoError(t, err)
	assert.Equal(t, config.File{Listen: config.DefaultListen, DataDir: "/var/dnsid", Zone: "agents.example.test", Entity: "agents.example.test", ErrorCodes: config.DefaultErrorCodes, Store: config.Plugin{Name: "sqlite"}}, *got)

	_, err = config.Load(filepath.Join(t.TempDir(), "missing.yaml"))
	require.Error(t, err)
	assert.ErrorIs(t, err, os.ErrNotExist)

	require.NoError(t, os.WriteFile(path, []byte("bogus: 1\n"), 0o600))
	_, err = config.Load(path)
	require.Error(t, err)
	assert.Contains(t, err.Error(), path, "the error names the file")
	assert.Contains(t, err.Error(), "field bogus not found")
}

type fakeConfig struct {
	Path    string `yaml:"path"`
	Retries int    `yaml:"retries"`
}

func TestPluginDecode(t *testing.T) {
	var c fakeConfig
	plugin := config.Plugin{Name: "fake", Config: map[string]any{"path": "/x", "retries": 3}}
	require.NoError(t, plugin.Decode(&c))
	assert.Equal(t, fakeConfig{Path: "/x", Retries: 3}, c)

	c = fakeConfig{Path: "kept"}
	require.NoError(t, config.Plugin{Name: "fake"}.Decode(&c), "no block leaves the struct as it was")
	assert.Equal(t, fakeConfig{Path: "kept"}, c)

	err := config.Plugin{Name: "fake", Config: map[string]any{"paht": "/x"}}.Decode(&c)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "fake block")
	assert.Contains(t, err.Error(), "field paht not found")

	err = config.Plugin{Name: "fake", Config: map[string]any{"retries": "many"}}.Decode(&c)
	require.Error(t, err, "a value of the wrong type is refused")
}
