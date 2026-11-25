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

// Package tlog holds what every transparency log plugin shares: the
// check of a log's prefix and scope, the log key and the witness key as
// note signing key files named for the origin, the witness's
// cosignature, and the policy document. Each plugin is a package below
// it, as tessera is.
package tlog

import (
	"cmp"
	"fmt"
	"time"

	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	formatlog "github.com/transparency-dev/formats/log"
	"golang.org/x/mod/sumdb/note"
)

// DefaultScope is the scope of a log whose configuration names none: a
// relying party verifies a public log with its default trust rules.
const DefaultScope = "public"

// witnessLabel names the witness in the policy document. It is a label
// the quorum line refers to; the key carries its own name.
const witnessLabel = "self"

// Origin checks prefix and scope the way dnsid-go's Reference.Validate
// will and returns the checkpoint origin, the prefix's host and path,
// with the scope it checked. An empty scope means DefaultScope.
func Origin(prefix, scope string) (origin, checkedScope string, err error) {
	scope = cmp.Or(scope, DefaultScope)
	ref := c2sptlog.Reference{Scope: scope, LogPrefix: prefix, StreamID: "-"}
	if err := ref.Validate(); err != nil {
		return "", "", fmt.Errorf("tlog: prefix %q with scope %q: %w", prefix, scope, err)
	}
	origin, err = ref.Origin()
	if err != nil {
		return "", "", fmt.Errorf("tlog: prefix %q: %w", prefix, err)
	}
	return origin, scope, nil
}

// Keys are a log's two keys: the log key, which signs every checkpoint
// under the origin's name, and the witness key, named witness.<origin>,
// which cosigns a checkpoint when it is read.
type Keys struct {
	origin      string
	logSigner   note.Signer
	logVerifier note.Verifier
	logKey      string
	witness     *cosigner
}

// OpenKeys reads the two key files, or generates and writes each that is
// missing, and checks each is named for origin. An empty path generates
// a key for this process alone. It returns an error naming both names
// for a key named for another origin, and for a file that is not a note
// signing key, which it never replaces. now is the cosignature's clock;
// nil means time.Now.
func OpenKeys(origin, logKeyFile, witnessKeyFile string, now func() time.Time) (*Keys, error) {
	if now == nil {
		now = time.Now
	}
	logKey, err := loadKey(logKeyFile, origin)
	if err != nil {
		return nil, fmt.Errorf("tlog: log key: %w", err)
	}
	logSigner, err := note.NewSigner(logKey)
	if err != nil {
		return nil, fmt.Errorf("tlog: log key: %w", err)
	}
	if logSigner.Name() != origin {
		return nil, fmt.Errorf("tlog: log key %s is named for the origin %q, but the external URL gives %q", logKeyFile, logSigner.Name(), origin)
	}
	logVKey, err := verifierKey(logKey)
	if err != nil {
		return nil, fmt.Errorf("tlog: log key: %w", err)
	}
	logVerifier, err := note.NewVerifier(logVKey)
	if err != nil {
		return nil, fmt.Errorf("tlog: log key: %w", err)
	}

	witnessName := "witness." + origin
	witnessKey, err := loadKey(witnessKeyFile, witnessName)
	if err != nil {
		return nil, fmt.Errorf("tlog: witness key: %w", err)
	}
	witness, err := newCosigner(witnessKey, now)
	if err != nil {
		return nil, fmt.Errorf("tlog: witness key: %w", err)
	}
	if witness.Name() != witnessName {
		return nil, fmt.Errorf("tlog: witness key %s is named %q, but the external URL gives %q", witnessKeyFile, witness.Name(), witnessName)
	}
	return &Keys{origin: origin, logSigner: logSigner, logVerifier: logVerifier, logKey: logVKey, witness: witness}, nil
}

// LogSigner signs a checkpoint with the log key.
func (k *Keys) LogSigner() note.Signer { return k.logSigner }

// LogKey is the log key's note verifier key.
func (k *Keys) LogKey() string { return k.logKey }

// WitnessKey is the witness key's cosignature/v1 verifier key.
func (k *Keys) WitnessKey() string { return k.witness.verifierKey }

// PolicyDocument is the tlog-policy document a verifier builds its
// policy from: the log key, the witness key and a quorum of that one
// witness.
func (k *Keys) PolicyDocument() []byte {
	return []byte("log " + k.logKey + "\nwitness " + witnessLabel + " " + k.witness.verifierKey + "\nquorum " + witnessLabel + "\n")
}

// Cosign checks that checkpoint is signed by the log key for the origin
// and returns it with the witness's cosignature added, carrying the time
// of the call. The bytes it is given are never changed.
func (k *Keys) Cosign(checkpoint []byte) ([]byte, error) {
	_, _, n, err := formatlog.ParseCheckpoint(checkpoint, k.origin, k.logVerifier)
	if err != nil {
		return nil, fmt.Errorf("tlog: the checkpoint is not signed by the log key: %w", err)
	}
	signed, err := note.Sign(n, k.witness)
	if err != nil {
		return nil, fmt.Errorf("tlog: cosigning the checkpoint: %w", err)
	}
	return signed, nil
}
