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
	// ReadEntry returns the exact bytes at index under a published checkpoint,
	// or os.ErrNotExist if that checkpoint does not cover index.
	ReadEntry(ctx context.Context, index uint64) ([]byte, error)
	// Size returns a readable log size, which may include unpublished entries.
	// A remote plugin may return its verified checkpoint's size.
	Size(ctx context.Context) (uint64, error)
	// Find returns entries for fqdn at or after from, in index order, only
	// after a published checkpoint covers them; absence is not definitive.
	Find(ctx context.Context, fqdn string, from uint64) ([]LoggedEntry, error)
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
