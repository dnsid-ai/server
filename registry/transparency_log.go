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

package registry

import (
	"context"

	dnsid "github.com/dnsid-ai/dnsid-go"
)

// TransparencyLog is the log the registry appends lifecycle entries to,
// and whose reference every record's lr carries. tessera.Log in
// components/tlog/tessera is the implementation shipped, and a log run
// elsewhere, such as one shared by many registries, attaches through the
// same interface.
type TransparencyLog interface {
	// Prefix is the log's URL as the record's lr names it: absolute, a
	// lower-cased host, no trailing slash, https under the public scope.
	Prefix() string
	// Scope is the reference's scope: public, testnet or private-<name>.
	Scope() string
	// Append returns an index once a published checkpoint commits to entry.
	// An error or cancellation does not establish absence; retrying identical
	// bytes may append another leaf for the same logical event.
	Append(ctx context.Context, entry []byte) (uint64, error)
	// Size returns a readable log size no greater than the index of any new
	// leaf appended after it returns; a smaller or stale value is safe.
	// It may include unpublished entries, or be a remote plugin's verified
	// checkpoint size.
	Size(ctx context.Context) (uint64, error)
	// Find returns up to limit entries at or after from in index order; zero
	// means no limit, and an empty fqdn disables filtering, including JSON parsing.
	// Results are checkpoint-covered, which may require waiting until publication
	// or ctx ends; an empty result is not definitive evidence of absence.
	Find(ctx context.Context, fqdn string, from, limit uint64) ([]LoggedEntry, error)
	// Checkpoint returns the current signed checkpoint with the witness
	// cosignatures the policy document's quorum needs, or os.ErrNotExist
	// before the first checkpoint is published.
	Checkpoint(ctx context.Context) ([]byte, error)
	// PolicyDocument is the tlog-policy document a verifier builds its
	// trust in this log from: the log key, the witnesses and the quorum.
	PolicyDocument() []byte
	// Close stops the log, waiting for queued entries within ctx.
	Close(ctx context.Context) error
}

// LoggedEntry is an entry found during bounded registry recovery.
type LoggedEntry = struct {
	Index uint64
	Entry []byte
}

// ExternalOrigin returns the origin the records carry for the external
// URL as configured: raw as "https://host" with the host lower-cased, or
// https://<zone> when raw is empty. New applies it; the composition root
// calls it to name the log's prefix before the registry exists.
func ExternalOrigin(zone, raw string) (string, error) {
	if raw != "" {
		return parseOrigin(raw)
	}
	zone, err := dnsid.NormalizeFQDN(zone)
	if err != nil {
		return "", err
	}
	return "https://" + zone, nil
}
