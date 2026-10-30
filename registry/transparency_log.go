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
	// Queue adds entry to the log and returns its index once the log has
	// sequenced it, before any checkpoint commits to it. The log writer
	// is its only caller. A log may not stop waiting when ctx ends, and
	// an entry whose Queue failed may still be sequenced.
	Queue(ctx context.Context, entry []byte) (uint64, error)
	// Await returns once a published checkpoint commits to the entry at
	// index, so the caller answers knowing the entry is in the log. It
	// returns ctx's error when ctx ends first.
	Await(ctx context.Context, index uint64) error
	// Size returns the number of entries the log holds, including any no
	// checkpoint covers yet, so an entry Queue sequenced before the call
	// is below it whether or not Queue returned. It never waits on the log.
	Size(ctx context.Context) (uint64, error)
	// Find returns the entries at or after index from, below Size, whose
	// fqdn member names the agent fqdn, in log order, each with its index,
	// once a published checkpoint commits to them. It is the registry's
	// lookup of its own writes, not a search API; a caller with no
	// position passes zero.
	Find(ctx context.Context, fqdn string, from uint64) ([]LoggedEntry, error)
	// Checkpoint returns the current signed checkpoint with the witness
	// cosignatures the policy document's quorum needs.
	Checkpoint(ctx context.Context) ([]byte, error)
	// PolicyDocument is the tlog-policy document a verifier builds its
	// trust in this log from: the log key, the witnesses and the quorum.
	PolicyDocument() []byte
	// Close stops the log, waiting for queued entries within ctx.
	Close(ctx context.Context) error
}

// LoggedEntry is one entry of the log at its index. It is an alias of an
// unnamed struct, so a plugin declares the same type without importing
// this package.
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
