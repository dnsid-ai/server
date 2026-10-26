package registry

import (
	"context"

	dnsid "github.com/dnsid-ai/dnsid-go"
)

// TransparencyLog is the log the registry appends lifecycle entries to
// and whose reference every record's lr carries. It is defined here
// because the registry is its consumer; tlog.Log, tessera on posix
// storage under the data directory, is the one implementation shipped,
// and a log run elsewhere, one shared by many registries, attaches
// through the same interface.
type TransparencyLog interface {
	// Prefix is the log's URL as the record's lr names it: absolute, a
	// lower-cased host, no trailing slash, https under the public scope.
	Prefix() string
	// Scope is the reference's scope: public, testnet or private-<name>.
	Scope() string
	// Append adds entry and returns its index once a published
	// checkpoint commits to it, so the caller answers knowing the entry
	// is in the log. It returns ctx's error when ctx ends first.
	Append(ctx context.Context, entry []byte) (uint64, error)
	// Checkpoint returns the current signed checkpoint with the witness
	// cosignatures the policy document's quorum needs.
	Checkpoint(ctx context.Context) ([]byte, error)
	// PolicyDocument is the tlog-policy document a verifier builds its
	// trust in this log from: the log key, the witnesses and the quorum.
	PolicyDocument() []byte
	// Close stops the log, waiting for queued entries within ctx.
	Close(ctx context.Context) error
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
