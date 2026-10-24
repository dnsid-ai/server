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

func env(vars map[string]string) func(string) (string, bool) {
	return func(name string) (string, bool) {
		v, ok := vars[name]
		return v, ok
	}
}

func TestParse(t *testing.T) {
	tests := []struct {
		name    string
		doc     string
		env     map[string]string
		want    config.File
		wantErr string
	}{
		{
			name: "a zone alone takes the defaults",
			doc:  "zone: agents.example.test\n",
			want: config.File{Listen: config.DefaultListen, DataDir: config.DefaultDataDir, Zone: "agents.example.test", Entity: "agents.example.test"},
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
base_url: https://registry.example.test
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
`,
			want: config.File{
				Listen:  "127.0.0.1:9090",
				DataDir: "/srv/dnsid",
				Zone:    "agents.example.test",
				Entity:  "example.test",
				BaseURL: "https://registry.example.test",
				Store: config.Plugin{
					Name:   "sqlite",
					Config: map[string]any{"path": "/srv/dnsid/registry.db", "busy_timeout": 5},
				},
				Auth:   config.Plugin{Name: "anonymous"},
				Signer: config.Plugin{Name: "file", Config: map[string]any{"path": "/srv/dnsid/entity.jwk"}},
			},
		},
		{
			name: "the base URL is a string the loader does not check",
			doc:  "zone: agents.example.test\nbase_url: not a url\n",
			want: config.File{Listen: config.DefaultListen, DataDir: config.DefaultDataDir, Zone: "agents.example.test", Entity: "agents.example.test", BaseURL: "not a url"},
		},
		{
			name: "the zone cache TTL is a duration",
			doc:  "zone: agents.example.test\nzone_cache_ttl: 5s\n",
			want: config.File{Listen: config.DefaultListen, DataDir: config.DefaultDataDir, Zone: "agents.example.test", Entity: "agents.example.test", ZoneCacheTTL: 5 * time.Second},
		},
		{
			name: "the dns block",
			doc: `
zone: agents.example.test
dns:
  name: memory
  config:
    zones: [other.example.test, "${EXTRA}"]
    listen: ${HOST}:5353
`,
			env: map[string]string{"EXTRA": "third.example.test", "HOST": "127.0.0.1"},
			want: config.File{
				Listen:  config.DefaultListen,
				DataDir: config.DefaultDataDir,
				Zone:    "agents.example.test",
				Entity:  "agents.example.test",
				DNS: config.Plugin{
					Name:   "memory",
					Config: map[string]any{"zones": []any{"other.example.test", "third.example.test"}, "listen": "127.0.0.1:5353"},
				},
			},
		},
		{
			name:    "an unset variable in the dns block is an error",
			doc:     "zone: agents.example.test\ndns:\n  config:\n    listen: ${DNSID_TEST_UNSET}\n",
			wantErr: "environment variable DNSID_TEST_UNSET is not set",
		},
		{
			name:    "an unknown key under the dns block is refused",
			doc:     "zone: agents.example.test\ndns:\n  listen: 127.0.0.1:5353\n",
			wantErr: "field listen not found",
		},
		{
			name: "no auth block leaves the part unselected",
			doc:  "zone: agents.example.test\nstore:\n  name: sqlite\n",
			want: config.File{Listen: config.DefaultListen, DataDir: config.DefaultDataDir, Zone: "agents.example.test", Entity: "agents.example.test", Store: config.Plugin{Name: "sqlite"}},
		},
		{
			name: "a block with a name only",
			doc:  "zone: agents.example.test\nstore:\n  name: sqlite\n",
			want: config.File{Listen: config.DefaultListen, DataDir: config.DefaultDataDir, Zone: "agents.example.test", Entity: "agents.example.test", Store: config.Plugin{Name: "sqlite"}},
		},
		{
			name: "references are expanded everywhere",
			doc: `
listen: ${HOST}:8080
data: ${DIR}
zone: agents.${TLD}
entity: ${TLD}
base_url: https://registry.${TLD}
store:
  name: ${STORE}
  config:
    path: ${DIR}/registry.db
    nested:
      dsn: user=${USER} password=${PASSWORD}
    list: ["${USER}", plain, 3]
auth:
  name: ${AUTH}
  config:
    bootstrap_key: ${PASSWORD}
signer:
  name: ${SIGNER}
  config:
    path: ${DIR}/entity.jwk
`,
			env: map[string]string{"HOST": "10.0.0.1", "DIR": "/data", "TLD": "example.test", "STORE": "sqlite", "USER": "u", "PASSWORD": "p w", "AUTH": "anonymous", "SIGNER": "file"},
			want: config.File{
				Listen:  "10.0.0.1:8080",
				DataDir: "/data",
				Zone:    "agents.example.test",
				Entity:  "example.test",
				BaseURL: "https://registry.example.test",
				Store: config.Plugin{
					Name: "sqlite",
					Config: map[string]any{
						"path":   "/data/registry.db",
						"nested": map[string]any{"dsn": "user=u password=p w"},
						"list":   []any{"u", "plain", 3},
					},
				},
				Auth: config.Plugin{
					Name:   "anonymous",
					Config: map[string]any{"bootstrap_key": "p w"},
				},
				Signer: config.Plugin{
					Name:   "file",
					Config: map[string]any{"path": "/data/entity.jwk"},
				},
			},
		},
		{
			name:    "an unset variable in the signer block is an error",
			doc:     "zone: agents.example.test\nsigner:\n  name: ${DNSID_TEST_UNSET}\n",
			wantErr: "environment variable DNSID_TEST_UNSET is not set",
		},
		{
			name:    "an unset variable in the base URL is an error",
			doc:     "zone: agents.example.test\nbase_url: ${DNSID_TEST_UNSET}\n",
			wantErr: "environment variable DNSID_TEST_UNSET is not set",
		},
		{
			name:    "an unset variable in the auth block is an error",
			doc:     "zone: agents.example.test\nauth:\n  name: ${DNSID_TEST_UNSET}\n",
			wantErr: "environment variable DNSID_TEST_UNSET is not set",
		},
		{
			name:    "an unset variable in the zone is an error",
			doc:     "zone: ${DNSID_TEST_UNSET}\n",
			wantErr: "environment variable DNSID_TEST_UNSET is not set",
		},
		{
			name: "a bare $NAME is not a reference",
			doc:  "zone: agents.example.test\nstore:\n  config:\n    path: $HOME/x\n",
			want: config.File{Listen: config.DefaultListen, DataDir: config.DefaultDataDir, Zone: "agents.example.test", Entity: "agents.example.test", Store: config.Plugin{Config: map[string]any{"path": "$HOME/x"}}},
		},
		{
			name:    "an unset variable is an error",
			doc:     "zone: agents.example.test\nstore:\n  config:\n    token: ${DNSID_TEST_UNSET}\n",
			wantErr: "environment variable DNSID_TEST_UNSET is not set",
		},
		{
			name:    "an unknown top-level field is refused",
			doc:     "listen: :8080\nstor:\n  name: sqlite\n",
			wantErr: "field stor not found",
		},
		{
			name:    "a misspelt base_url is refused",
			doc:     "zone: agents.example.test\nbase-url: https://registry.example.test\n",
			wantErr: "field base-url not found",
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
			got, err := config.Parse(strings.NewReader(tt.doc), env(tt.env))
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
	t.Setenv("DNSID_TEST_DIR", "/var/dnsid")
	path := filepath.Join(t.TempDir(), "dnsid.yaml")
	require.NoError(t, os.WriteFile(path, []byte("data: ${DNSID_TEST_DIR}\nzone: agents.example.test\nstore:\n  name: sqlite\n"), 0o600))

	got, err := config.Load(path)
	require.NoError(t, err)
	assert.Equal(t, config.File{Listen: config.DefaultListen, DataDir: "/var/dnsid", Zone: "agents.example.test", Entity: "agents.example.test", Store: config.Plugin{Name: "sqlite"}}, *got)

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
