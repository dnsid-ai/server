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

// Package dns holds what every DNS provider plugin shares: the name
// normalisation and the check of an agent's record set. Each plugin is a
// package below it, as memory and zonefile are.
package dns

import (
	"context"
	"fmt"
	"strings"

	"github.com/dnsid-ai/server/registry"
)

// Normalize lower-cases a DNS name and drops its trailing dot. It checks
// nothing: a record's owner can carry a label, such as _dnsid, that a
// host name cannot.
func Normalize(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

// Check normalises the arguments of Publish and refuses what no provider
// could store: a context that has ended, an agent that is neither the
// zone nor under it, no records, or a record whose owner is not the
// agent's name or under it. It returns copies of the records
// with their names normalised and their types upper-cased.
func Check(ctx context.Context, zone, fqdn string, records []registry.Record) (string, string, []registry.Record, error) {
	if err := ctx.Err(); err != nil {
		return "", "", nil, err
	}
	zone, fqdn = Normalize(zone), Normalize(fqdn)
	if fqdn != zone && !strings.HasSuffix(fqdn, "."+zone) {
		return "", "", nil, fmt.Errorf("dns: %s is not at or under %s", fqdn, zone)
	}
	if len(records) == 0 {
		return "", "", nil, fmt.Errorf("dns: no records for %s", fqdn)
	}
	out := make([]registry.Record, len(records))
	for i, r := range records {
		r.Name = Normalize(r.Name)
		if r.Name != fqdn && !strings.HasSuffix(r.Name, "."+fqdn) {
			return "", "", nil, fmt.Errorf("dns: record %s is not at or under %s", r.Name, fqdn)
		}
		r.Type = strings.ToUpper(r.Type)
		out[i] = r
	}
	return zone, fqdn, out, nil
}
