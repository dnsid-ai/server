// Package config loads the server's configuration file (ADR 0003): one
// YAML document with the server's own settings at the top level and, for
// each replaceable part, a block naming the plugin that implements it and
// carrying the plugin's settings. The loader does not interpret those;
// the composition root decodes them into the struct the plugin exports.
// This is the only package that imports the YAML library.
//
// The file is named by --config or DNSID_CONFIG. Without one the server
// runs the local profile, which the composition root builds itself.
//
//	listen: :8080
//	data: /data
//	zone: agents.example.com
//	entity: example.com
//	base_url: https://registry.example.com
//	zone_cache_ttl: 1m
//	store:
//	  name: sqlite
//	  config:
//	    path: /data/registry.db
//	auth:
//	  name: anonymous
//	signer:
//	  name: file
//	dns:
//	  name: zonefile
//	  config:
//	    zones: [other.example.com]
//
// Every string value can reference an environment variable as ${NAME}.
// The loader replaces the reference and refuses an unset variable, so a
// secret stays out of the file and a missing one fails at start, before
// first use.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"time"

	"go.yaml.in/yaml/v3"
)

// Defaults for the server's own settings, applied when the file leaves
// them out. Listen binds every interface because the container does not
// terminate TLS and sits behind the operator's ingress or the local
// harness. DataDir is the one persistent volume.
const (
	DefaultListen  = ":8080"
	DefaultDataDir = "/data"
)

// File is the configuration document. The top level is closed: a field
// not declared here is an error, so a misspelt key cannot silently fall
// back to a default. A later step adds a field here as its replaceable
// part lands.
type File struct {
	// Listen is the address the HTTP server binds.
	Listen string `yaml:"listen"`
	// DataDir is the directory on the persistent volume for the store, the
	// log and key material.
	DataDir string `yaml:"data"`
	// Zone is the default managed zone: the one an agent that requested no
	// name is named under. The DNS provider says which zones exist.
	// Required.
	Zone string `yaml:"zone"`
	// Entity is the accountable entity, the gi of every record this
	// registry publishes. Empty means the zone.
	Entity string `yaml:"entity"`
	// BaseURL is the https origin the operator serves the API at, such
	// as https://registry.example.com, where the status document and the
	// log live. Empty means https://<zone>; the registry checks the form.
	BaseURL string `yaml:"base_url"`
	// ZoneCacheTTL is how long the registry keeps the DNS provider's
	// answer about whether a zone exists. Zero means the registry's
	// default, a minute.
	ZoneCacheTTL time.Duration `yaml:"zone_cache_ttl"`
	// Store selects and configures the registry's Store.
	Store Plugin `yaml:"store"`
	// Auth selects and configures the server's Authenticator. No block
	// means no authenticator: the server refuses every /api/v1 request.
	Auth Plugin `yaml:"auth"`
	// Signer selects and configures the entity key.
	Signer Plugin `yaml:"signer"`
	// DNS selects and configures the registry's DNSProvider. No block
	// means the memory provider holding the zone alone.
	DNS Plugin `yaml:"dns"`
}

// Plugin is one block of the file: the implementation of a replaceable
// part, selected by Name, and its settings in Config, which the loader
// leaves as it found them. Decode hands them to the plugin's own Config
// struct.
type Plugin struct {
	Name   string         `yaml:"name"`
	Config map[string]any `yaml:"config"`
}

// Decode fills v, a pointer to the plugin's exported Config struct, from
// its settings. A key the struct does not declare is an error, for the
// same reason as at the top level.
func (s Plugin) Decode(v any) error {
	if len(s.Config) == 0 {
		return nil
	}
	raw, err := yaml.Marshal(s.Config)
	if err != nil {
		return fmt.Errorf("config: encode %s block: %w", s.Name, err)
	}
	if err := decodeStrict(bytes.NewReader(raw), v); err != nil {
		return fmt.Errorf("config: %s block: %w", s.Name, err)
	}
	return nil
}

// Load reads the file at path, expands ${NAME} references from the
// environment and applies the defaults.
func Load(path string) (*File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	defer f.Close()
	file, err := Parse(f, os.LookupEnv)
	if err != nil {
		return nil, fmt.Errorf("config: %s: %w", path, err)
	}
	return file, nil
}

// Parse reads a document from r, expands ${NAME} references through
// lookup, which reports whether NAME is set, and applies the defaults. A
// file must name its zone: a file means a deployment, and a deployment
// does not register agents under a zone it never chose. Load is Parse
// over a file and the process environment.
func Parse(r io.Reader, lookup func(name string) (string, bool)) (*File, error) {
	var file File
	if err := decodeStrict(r, &file); err != nil {
		return nil, err
	}
	expanded, err := expand(file, lookup)
	if err != nil {
		return nil, err
	}
	if expanded.Zone == "" {
		return nil, errors.New("zone is required: the managed zone agents are named under")
	}
	if expanded.Listen == "" {
		expanded.Listen = DefaultListen
	}
	if expanded.DataDir == "" {
		expanded.DataDir = DefaultDataDir
	}
	if expanded.Entity == "" {
		expanded.Entity = expanded.Zone
	}
	return &expanded, nil
}

// decodeStrict decodes one document into v and refuses a field v does not
// declare. An empty document leaves v as it was.
func decodeStrict(r io.Reader, v any) error {
	dec := yaml.NewDecoder(r)
	dec.KnownFields(true)
	if err := dec.Decode(v); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

// reference matches ${NAME} where NAME is a shell identifier. Nothing
// else is special: a bare $NAME is left alone.
var reference = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// expand replaces every ${NAME} in the file's string values, at the top
// level and anywhere inside a plugin's settings.
func expand(file File, lookup func(string) (string, bool)) (File, error) {
	for _, s := range []*string{&file.Listen, &file.DataDir, &file.Zone, &file.Entity, &file.BaseURL} {
		v, err := expandString(*s, lookup)
		if err != nil {
			return File{}, err
		}
		*s = v
	}
	for _, p := range []*Plugin{&file.Store, &file.Auth, &file.Signer, &file.DNS} {
		if err := expandPlugin(p, lookup); err != nil {
			return File{}, err
		}
	}
	return file, nil
}

// expandPlugin replaces references in a block's name and settings.
func expandPlugin(p *Plugin, lookup func(string) (string, bool)) error {
	name, err := expandString(p.Name, lookup)
	if err != nil {
		return err
	}
	cfg, err := expandMap(p.Config, lookup)
	if err != nil {
		return err
	}
	p.Name, p.Config = name, cfg
	return nil
}

func expandMap(m map[string]any, lookup func(string) (string, bool)) (map[string]any, error) {
	if m == nil {
		return nil, nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		expanded, err := expandValue(v, lookup)
		if err != nil {
			return nil, err
		}
		out[k] = expanded
	}
	return out, nil
}

// expandValue walks a decoded YAML value and replaces references in every
// string scalar. Numbers, booleans and nulls are returned as they are.
func expandValue(v any, lookup func(string) (string, bool)) (any, error) {
	switch x := v.(type) {
	case string:
		return expandString(x, lookup)
	case map[string]any:
		return expandMap(x, lookup)
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			expanded, err := expandValue(val, lookup)
			if err != nil {
				return nil, err
			}
			out[i] = expanded
		}
		return out, nil
	default:
		return v, nil
	}
}

func expandString(s string, lookup func(string) (string, bool)) (string, error) {
	var unset string
	out := reference.ReplaceAllStringFunc(s, func(ref string) string {
		name := reference.FindStringSubmatch(ref)[1]
		value, ok := lookup(name)
		if !ok && unset == "" {
			unset = name
		}
		return value
	})
	if unset != "" {
		return "", fmt.Errorf("environment variable %s is not set", unset)
	}
	return out, nil
}
