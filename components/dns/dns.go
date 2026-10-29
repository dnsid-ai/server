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

// Check normalises the arguments of Publish and Update and refuses what
// no provider could store: a context that has ended, an agent that is
// neither the zone nor under it, no records, or a record whose owner is
// not the agent's name or under it. It returns copies of the records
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
