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

package config

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// Secret is a plugin setting that may hold a secret. The file gives it as
// a plain value, as {file: PATH}, the file's contents less one trailing
// newline or CRLF, or as {env: NAME}, the variable's value; the block's Decode
// resolves it and fails on a missing file or an unset variable, naming
// it. It prints as [secret], and only Reveal returns the value.
type Secret struct {
	value string
}

// Reveal returns the secret's value.
func (s Secret) Reveal() string { return s.value }

// redacted is what a Secret prints as.
const redacted = "[secret]"

// String returns [secret], for a caller that takes a fmt.Stringer.
func (Secret) String() string { return redacted }

// Format writes [secret] for every fmt verb, so no verb reaches the value.
func (Secret) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, redacted) }

// UnmarshalYAML takes yaml's unmarshal function rather than a node, so the
// type names nothing of the YAML library.
func (s *Secret) UnmarshalYAML(unmarshal func(any) error) error {
	var plain string
	if unmarshal(&plain) == nil {
		s.value = plain
		return nil
	}
	var source struct {
		File string `yaml:"file"`
		Env  string `yaml:"env"`
	}
	if err := unmarshal(&source); err != nil {
		// A mapping keeps yaml's error, such as an unknown key; anything else is the wrong form.
		var mapping map[string]any
		if unmarshal(&mapping) == nil {
			return err
		}
		return errors.New("a secret is a value, {file: PATH} or {env: NAME}")
	}
	switch {
	case source.File != "" && source.Env != "":
		return errors.New("a secret names both file and env")
	case source.File != "":
		b, err := os.ReadFile(source.File)
		if err != nil {
			return fmt.Errorf("secret: %w", err)
		}
		s.value = string(b)
		if v, ok := strings.CutSuffix(s.value, "\r\n"); ok {
			s.value = v
		} else {
			s.value = strings.TrimSuffix(s.value, "\n")
		}
	case source.Env != "":
		v, ok := os.LookupEnv(source.Env)
		if !ok {
			return fmt.Errorf("secret: environment variable %s is not set", source.Env)
		}
		s.value = v
	default:
		return errors.New("a secret names neither file nor env")
	}
	return nil
}
