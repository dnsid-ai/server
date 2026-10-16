package scenarios

import (
	"bytes"
	"context"
	"fmt"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"

	"github.com/dnsid-ai/server/conformance"
)

// logIssuanceEntry follows the record's lr into the log the way a
// relying party does and finds the agent's ISSUANCE there. The entries of
// the stream the reference names are read out of the entry bundles. The
// first must be a canonical ISSUANCE for the agent and its gi. The keys it
// embeds must be the ones the record's ku and ek serve, and both lifecycle
// signatures must verify under them, as dnsid-go checks them.
func logIssuanceEntry() *conformance.Scenario {
	var (
		rec      *dnsid.TXTRecord
		ref      c2sptlog.Reference
		entries  []streamEntry
		prepared *c2sptlog.PreparedEvent
		event    dnsidlog.LogEvent
	)
	return &conformance.Scenario{
		ID:      "log-issuance-entry",
		Suite:   conformance.SuiteSpec,
		SpecRef: "8",
		Tags:    []string{conformance.TagRequired},
		Steps: []conformance.Step{
			{
				Name: "resolve-record",
				Run: func(ctx context.Context, t *conformance.Target) error {
					var err error
					if rec, err = publishedRecord(ctx, t); err != nil {
						return err
					}
					if ref, err = c2sptlog.ParseReference(rec.LogRef); err != nil {
						return fmt.Errorf("lr %q is not a c2sp-tlog reference: %w", rec.LogRef, err)
					}
					return nil
				},
			},
			{
				Name: "stream-has-entries",
				Run: func(ctx context.Context, t *conformance.Target) error {
					var err error
					if entries, err = streamEntries(ctx, t, ref); err != nil {
						return err
					}
					if len(entries) == 0 {
						return fmt.Errorf("the log at %s holds no entry of stream %s: lr names an empty stream", ref.LogPrefix, ref.StreamID)
					}
					return nil
				},
			},
			{
				Name: "issuance-entry",
				Run: func(ctx context.Context, t *conformance.Target) error {
					client, err := c2sptlog.New(ref.String())
					if err != nil {
						return err
					}
					first := entries[0]
					if prepared, err = client.ParsePreparedEvent(first.Entry); err != nil {
						return fmt.Errorf("entry %d is not a lifecycle entry for the stream: %w", first.Index, err)
					}
					if event, err = streamEvent(ref, first, t.AgentFQDN, dnsidlog.LogEventIssuance); err != nil {
						return fmt.Errorf("the stream must begin with the agent's ISSUANCE: %w", err)
					}
					if event.GovernanceID != rec.GovernanceID {
						return fmt.Errorf("the ISSUANCE names gi %q, the record %q", event.GovernanceID, rec.GovernanceID)
					}
					return nil
				},
			},
			{
				Name: "keys-match-record",
				Run: func(ctx context.Context, t *conformance.Target) error {
					ku, err := fetchKeySet(ctx, t, rec.KeyURI)
					if err != nil {
						return err
					}
					operational, err := ku.CurrentOperationalSigningKey(dnsid.DefaultPublishProfile)
					if err != nil {
						return fmt.Errorf("the JWKS at %s does not serve one current operational key: %w", rec.KeyURI, err)
					}
					ek, err := fetchKeySet(ctx, t, rec.EntityKeyURI)
					if err != nil {
						return err
					}
					entity, err := recordSigningKey(ek, rec.EntityKeyURI)
					if err != nil {
						return err
					}
					kuThumb, _ := operational.Thumbprint()
					ekThumb, _ := entity.Thumbprint()
					switch {
					case event.InitialOperationalThumbprint != kuThumb:
						return fmt.Errorf("the ISSUANCE binds operational key %s, the record's ku serves %s", event.InitialOperationalThumbprint, kuThumb)
					case event.InitialEntityThumbprint != ekThumb:
						return fmt.Errorf("the ISSUANCE binds entity key %s, the record's ek serves %s", event.InitialEntityThumbprint, ekThumb)
					}
					return nil
				},
			},
			{
				Name: "signatures-verify",
				Run: func(ctx context.Context, _ *conformance.Target) error {
					client, err := c2sptlog.New(ref.String())
					if err != nil {
						return err
					}
					canonical, err := client.PreparedEntryBytes(ctx, prepared)
					if err != nil {
						return fmt.Errorf("dnsid-go does not accept the ISSUANCE's signatures: %w", err)
					}
					if !bytes.Equal(canonical, entries[0].Entry) {
						return fmt.Errorf("the ISSUANCE in the log is not in canonical form")
					}
					return nil
				},
			},
		},
	}
}
