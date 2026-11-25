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

// Package token is the authenticator plugin that holds an admin token and
// a user token, each in a file under the data directory.
package token

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/dnsid-ai/server/server"
)

// The plugin's files under the data directory: the admin token and the
// user token.
const (
	AdminFile = "admin.token"
	UserFile  = "api.token"
)

// minLength is the shortest token a file may hold, the length of a
// generated one without its dashes; maxSize is the largest file.
const (
	minLength = 32
	maxSize   = 4096
)

// Token is the authenticator selected by auth: {name: token}. It keeps
// the SHA-256 of the admin token and of the user token and nothing else.
type Token struct {
	dir       string
	tokens    []tokenHash
	generated []string
}

// tokenHash is one token's SHA-256 and the principal it authenticates as.
type tokenHash struct {
	sum       [sha256.Size]byte
	principal server.Principal
}

// Config is the token block of the configuration file (ADR 0003). It has
// no settings; it exists so that a key under the block is refused the way
// every plugin's unknown key is.
type Config struct{}

// Open reads AdminFile and UserFile under dir, first
// generating either that is missing with mode 0600. It returns an error
// naming the file, and leaves the file as it is, when the file's mode lets
// group or other access it, when it cannot be read, when it is larger than
// 4096 bytes, or when it holds fewer than 32 characters; and an error when
// both files hold the same token.
func Open(dir string) (*Token, error) {
	t := &Token{dir: dir}
	for _, f := range []struct {
		name string
		role server.Role
	}{{AdminFile, server.RoleAdmin}, {UserFile, server.RoleUser}} {
		path := filepath.Join(dir, f.name)
		created, err := createToken(path)
		if err != nil {
			return nil, err
		}
		if created {
			t.generated = append(t.generated, path)
		}
		token, err := readToken(path)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256([]byte(token))
		for _, other := range t.tokens {
			if sum == other.sum {
				return nil, fmt.Errorf("token files %s and %s hold the same token", filepath.Join(dir, AdminFile), path)
			}
		}
		t.tokens = append(t.tokens, tokenHash{sum: sum, principal: server.Principal{Name: string(f.role), Role: f.role}})
	}
	return t, nil
}

// createToken writes a new token to path with mode 0600 unless a file is
// there, and reports whether it wrote one.
func createToken(path string) (bool, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return false, fmt.Errorf("token file: %w", err)
	}
	// O_EXCL, so a file already there, whatever it holds, is never replaced.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("token file: %w", err)
	}
	_, err = io.WriteString(f, newToken()+"\n")
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return false, fmt.Errorf("token file: %w", err)
	}
	return true, nil
}

// newToken is 160 random bits as lowercase base32 without padding, in
// groups of four joined by dashes.
func newToken() string {
	var b [20]byte
	rand.Read(b[:]) // never returns an error since Go 1.24
	s := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b[:]))
	groups := make([]string, 0, len(s)/4)
	for i := 0; i < len(s); i += 4 {
		groups = append(groups, s[i:i+4])
	}
	return strings.Join(groups, "-")
}

// readToken returns the token in the file at path, trimmed of surrounding
// whitespace, after checking that only its owner can access it.
func readToken(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("token file: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("token file: %w", err)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return "", fmt.Errorf("token file %s has mode %04o, which lets group or other access it; run chmod 600 on it", path, perm)
	}
	if info.Size() > maxSize {
		return "", fmt.Errorf("token file %s holds %d bytes, want at most %d", path, info.Size(), maxSize)
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		return "", fmt.Errorf("token file: %w", err)
	}
	token := strings.TrimSpace(string(raw))
	if len(token) < minLength {
		return "", fmt.Errorf("token file %s holds %d characters, want at least %d", path, len(token), minLength)
	}
	return token, nil
}

// ApplyLogger warns that the tokens are stored unencrypted, then logs
// each token file Open generated, never a token.
func (t *Token) ApplyLogger(logger *slog.Logger) {
	logger.Warn("auth is token: the admin and user tokens are stored unencrypted in " + t.dir + ", so anyone who can read it can call the API")
	for _, path := range t.generated {
		logger.Info("auth: generated the token file " + path)
	}
}

// Authenticate implements server.Authenticator. A request whose Authorization
// is Bearer, in any case, and a token whose SHA-256 is one of the two
// held gets that token's principal; any other request gets nil.
func (t *Token) Authenticate(r *http.Request) (*server.Principal, error) {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return nil, nil
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(token)))
	var found *server.Principal
	for i := range t.tokens {
		if subtle.ConstantTimeCompare(sum[:], t.tokens[i].sum[:]) == 1 {
			p := t.tokens[i].principal
			found = &p
		}
	}
	return found, nil
}
