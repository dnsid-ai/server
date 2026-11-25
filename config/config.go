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

// Package config loads the server's configuration file (ADR 0003): one
// YAML document with the server's own settings at the top level and, for
// each replaceable part, a block naming the plugin that implements it and
// carrying the plugin's settings. The loader does not interpret those;
// the composition root decodes them into the struct the plugin exports.
// It imports the YAML library, as server does for its error code profiles.
//
// The file is named by --config or DNSID_CONFIG. Without one the server
// runs the local profile, which the composition root builds itself.
//
//	listen: :8080
//	data: /data
//	zone: agents.example.com
//	entity: example.com
//	external_url: https://registry.example.com
//	zone_cache_ttl: 1m
//	resume_interval: 1m
//	error_codes: default
//	log_format: json
//	max_request_bytes: 1048576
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
//	tlog:
//	  name: tessera
//
// The loader reads the file as written: nothing in it is expanded from
// the environment, and the file carries no secret.
package config

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"go.yaml.in/yaml/v3"
)

// Defaults for the server's own settings, applied when the file leaves
// them out. Listen binds every interface because the container does not
// terminate TLS and sits behind the operator's ingress or the local
// harness. DataDir is the one persistent volume. DefaultErrorCodes is
// the server's own error code profile.
const (
	DefaultListen     = ":8080"
	DefaultDataDir    = "/data"
	DefaultErrorCodes = "default"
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
	// ExternalURL is the origin written into the _dnsid records for the
	// HTTP endpoints directed at this server, such as
	// https://registry.example.com; every agent's name also resolves to
	// its host. Empty means https://<zone>; the registry checks the form.
	ExternalURL string `yaml:"external_url"`
	// ZoneCacheTTL is how long the registry keeps the DNS provider's
	// answer about whether a zone exists. Zero means the registry's
	// default, a minute.
	ZoneCacheTTL time.Duration `yaml:"zone_cache_ttl"`
	// ResumeInterval is the time between two runs of the resume pending
	// process. Zero means DefaultResumeInterval.
	ResumeInterval time.Duration `yaml:"resume_interval"`
	// ErrorCodes names the error code profile the server answers with: a
	// built-in profile, default or legacy, or the path of a YAML file
	// mapping keys to error codes, relative to DataDir unless absolute.
	ErrorCodes string `yaml:"error_codes"`
	// LogFormat is how the server writes its log: LogFormatJSON, one JSON
	// object per line, or LogFormatText. Empty means LogFormatJSON.
	LogFormat string `yaml:"log_format"`
	// MaxRequestBytes is the largest request body the server reads. Zero
	// means a megabyte.
	MaxRequestBytes int64 `yaml:"max_request_bytes"`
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
	// TLog selects and configures the transparency log. No block means
	// tessera under the data directory.
	TLog Plugin `yaml:"tlog"`
	// Events selects where the event of every transition goes. No block
	// means the log plugin: one line per event in the server's log.
	Events Plugin `yaml:"events"`
}

// Plugin is one block of the file: the implementation of a replaceable
// part, selected by Name, and its settings in Config, which the loader
// leaves as it found them. Decode hands them to the plugin's own Config
// struct.
type Plugin struct {
	Name   string         `yaml:"name"`
	Config map[string]any `yaml:"config"`
}

// The values of log_format.
const (
	LogFormatJSON = "json"
	LogFormatText = "text"
)

// DefaultResumeInterval is the time between two runs of the resume
// pending process when the file names none.
const DefaultResumeInterval = time.Minute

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

// Load reads the file at path and applies the defaults.
func Load(path string) (*File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	defer f.Close()
	file, err := Parse(f)
	if err != nil {
		return nil, fmt.Errorf("config: %s: %w", path, err)
	}
	return file, nil
}

// Parse reads a document from r and applies the defaults. A file must
// name its zone: a file means a deployment, and a deployment does not
// register agents under a zone it never chose. Load is Parse over a
// file.
func Parse(r io.Reader) (*File, error) {
	var file File
	if err := decodeStrict(r, &file); err != nil {
		return nil, err
	}
	if file.Zone == "" {
		return nil, errors.New("zone is required: the managed zone agents are named under")
	}
	file.Listen = cmp.Or(file.Listen, DefaultListen)
	file.DataDir = cmp.Or(file.DataDir, DefaultDataDir)
	file.Entity = cmp.Or(file.Entity, file.Zone)
	file.ErrorCodes = cmp.Or(file.ErrorCodes, DefaultErrorCodes)
	if file.ResumeInterval < 0 {
		return nil, fmt.Errorf("resume_interval %s is negative", file.ResumeInterval)
	}
	if file.MaxRequestBytes < 0 {
		return nil, fmt.Errorf("max_request_bytes %d is negative", file.MaxRequestBytes)
	}
	return &file, nil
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
