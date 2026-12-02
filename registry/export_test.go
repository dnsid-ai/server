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
	"encoding/json"
	"fmt"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"

	dnsidcrypto "github.com/dnsid-ai/server/crypto"
)

// SetResumeTimeout shortens r's resume timeout for a test.
func SetResumeTimeout(r *Registry, d time.Duration) { r.resumeTimeout = d }

// DropAcknowledged makes r drop every acknowledged name, as a full channel
// does.
func DropAcknowledged(r *Registry) { r.acknowledged = make(chan string) }

// Acknowledged is r's channel of acknowledged names, which Run reads.
func Acknowledged(r *Registry) <-chan string { return r.acknowledged }

// WarnRunning is what Run does with a tick that finds a run still going.
func WarnRunning(r *Registry) { r.warnRunning() }

// ResumeAcknowledged is what Run does with one acknowledged name.
func ResumeAcknowledged(ctx context.Context, r *Registry, fqdn string) (pending bool, err error) {
	return r.resumeAcknowledged(ctx, fqdn)
}

// ResumeNext takes the next acknowledged name and does what Run does with
// it.
func ResumeNext(ctx context.Context, r *Registry) (pending bool, err error) {
	return r.resumeAcknowledged(ctx, <-r.acknowledged)
}

// Journaled reports whether r's journal holds rows for fqdn.
func Journaled(ctx context.Context, r *Registry, fqdn string) (bool, error) {
	queue, err := r.journal.Pending(ctx, fqdn)
	return len(queue) > 0, err
}

// IssuanceHead is the chain head an ISSUANCE read back from the log
// leaves: sequence zero, its event ID and hash, and the ACTIVE state's hash
// over the keys it names.
func IssuanceHead(fqdn string, l LoggedEntry) (*ChainHead, error) {
	id, _, _, err := entryChain(l.Entry)
	if err != nil {
		return nil, err
	}
	var keys struct {
		EK json.RawMessage `json:"ek"`
		KU json.RawMessage `json:"ku"`
	}
	if err := json.Unmarshal(l.Entry, &keys); err != nil {
		return nil, fmt.Errorf("registry: reading the keys of the ISSUANCE of %s: %w", fqdn, err)
	}
	ek, err := ParseOperationalKey(keys.EK)
	if err != nil {
		return nil, fmt.Errorf("registry: the entity key of the ISSUANCE of %s: %w", fqdn, err)
	}
	ku, err := ParseOperationalKey(keys.KU)
	if err != nil {
		return nil, fmt.Errorf("registry: the operational key of the ISSUANCE of %s: %w", fqdn, err)
	}
	return &ChainHead{Type: dnsidlog.LogEventIssuance, Sequence: 0, EventID: id, EntryHash: dnsidcrypto.EntryHash(l.Entry), StateHash: dnsidcrypto.StateHash(fqdn, string(dnsidlog.AgentStateActive), ek.thumbprint(), ku.thumbprint()), Index: l.Index}, nil
}

// PrepareIssuance builds and entity-signs the agent's ISSUANCE timestamped
// at, to the second, as PreparedIssuance does at CreatedAt.
func PrepareIssuance(ctx context.Context, r *Registry, agent *Agent, at time.Time) ([]byte, error) {
	return r.prepareIssuance(ctx, agent, at)
}

// HoldAgent claims fqdn as a call writing its log entry does, and returns
// the release.
func HoldAgent(r *Registry, fqdn string) func() {
	if !r.claim(fqdn) {
		panic("registry: " + fqdn + " is held")
	}
	return func() { r.release(fqdn) }
}

// IssueHeld journals entry as fqdn's ISSUANCE and resumes it, for a caller
// that holds fqdn.
func IssueHeld(ctx context.Context, r *Registry, fqdn string, entry []byte) error {
	if err := r.journalEntry(ctx, fqdn, 0, dnsidlog.LogEventIssuance, entry, r.logSize.Load()); err != nil {
		return err
	}
	_, _, err := r.resume(ctx, fqdn)
	return err
}
