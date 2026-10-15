package scenarios

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"

	"github.com/dnsid-ai/server/conformance"
)

// tlogIssuance logs an agent's ISSUANCE the way dnsid-go's managed
// issuance does and checks the registry's write surface. The prepared
// entry is the bilateral binding of this agent with the entity signature
// in place. The countersigned bytes are accepted with their hash, an
// index and a final event reference, and the exact bytes sit in the log
// at that index. The same bytes submitted again are accepted at the same
// index. A second ISSUANCE, a tampered entry, an agent that has not
// answered its challenge and an unknown agent are refused.
func tlogIssuance() *conformance.Scenario {
	var (
		a, unverified *agent
		prepared      *c2sptlog.PreparedEvent
		entry         []byte
		result        *submissionResult
	)
	return &conformance.Scenario{
		ID:    "tlog-issuance",
		Suite: conformance.SuiteTLogWrite,
		Tags:  []string{conformance.TagRequired},
		Steps: []conformance.Step{
			{
				Name: "register",
				Run: func(ctx context.Context, t *conformance.Target) error {
					var err error
					if a, err = newAgent(); err != nil {
						return err
					}
					return a.register(ctx, t)
				},
			},
			{
				Name: "answer-challenge",
				Run: func(ctx context.Context, t *conformance.Target) error {
					if err := a.answerChallenge(ctx, t); err != nil {
						return err
					}
					return a.expectReady(ctx, t)
				},
			},
			{
				Name: "prepare-issuance",
				Run: func(ctx context.Context, t *conformance.Target) error {
					var err error
					prepared, err = a.prepareIssuance(ctx, t)
					return err
				},
			},
			{
				Name: "countersign",
				Run: func(ctx context.Context, t *conformance.Target) error {
					var err error
					entry, err = a.signEntry(ctx, t, prepared, c2sptlog.SignerOperationalCountersignature)
					return err
				},
			},
			{
				Name: "tampered-entry-refused",
				Run: func(ctx context.Context, t *conformance.Target) error {
					tampered := []byte(strings.Replace(string(entry), `"sig":"`, `"sig":"AAAA`, 1))
					if bytes.Equal(tampered, entry) {
						return fmt.Errorf("the entry carries no signature to tamper with")
					}
					res, err := a.submit(ctx, t, tampered)
					if err == nil && res.State == submissionRejected {
						return nil
					}
					return expectAPIError(err, "POST "+a.path("/tlog/events")+" with a broken signature", http.StatusBadRequest, "")
				},
			},
			{
				Name: "submit-entry",
				Run: func(ctx context.Context, t *conformance.Target) error {
					var err error
					if result, err = a.submit(ctx, t, entry); err != nil {
						return err
					}
					if err := a.expectAccepted(ctx, t, result, entry); err != nil {
						return err
					}
					kid, _ := a.keys.JWK().KeyID()
					if result.KeyID != "" && result.KeyID != kid {
						return fmt.Errorf("submission key_id = %q, want the agent's key %q", result.KeyID, kid)
					}
					return nil
				},
			},
			{
				Name: "entry-in-log",
				Run: func(ctx context.Context, t *conformance.Target) error {
					ref, err := a.logRef(ctx, t)
					if err != nil {
						return err
					}
					entries, err := streamEntries(ctx, t, ref)
					if err != nil {
						return err
					}
					for _, se := range entries {
						if se.Index == *result.Index {
							if !bytes.Equal(se.Entry, entry) {
								return fmt.Errorf("the log holds other bytes at index %d than the ones accepted", se.Index)
							}
							return nil
						}
					}
					return fmt.Errorf("the log has no entry of stream %s at the accepted index %d (%d entries of the stream found)", ref.StreamID, *result.Index, len(entries))
				},
			},
			{
				Name: "resubmit-same-bytes",
				Run: func(ctx context.Context, t *conformance.Target) error {
					again, err := a.submit(ctx, t, entry)
					if err != nil {
						return fmt.Errorf("resubmitting the accepted bytes: %w", err)
					}
					if err := a.expectAccepted(ctx, t, again, entry); err != nil {
						return err
					}
					if *again.Index != *result.Index {
						return fmt.Errorf("the same bytes were accepted again at index %d, want the first index %d", *again.Index, *result.Index)
					}
					return nil
				},
			},
			{
				Name: "second-issuance-refused",
				Run: func(ctx context.Context, t *conformance.Target) error {
					_, _, err := a.prepare(ctx, t, "/tlog/issuance/prepare", nil)
					return expectAPIError(err, "POST "+a.path("/tlog/issuance/prepare")+" for a stream that has its ISSUANCE", http.StatusConflict, "")
				},
			},
			{
				Name: "unverified-agent-refused",
				Run: func(ctx context.Context, t *conformance.Target) error {
					var err error
					if unverified, err = newAgent(); err != nil {
						return err
					}
					if err := unverified.register(ctx, t); err != nil {
						return err
					}
					_, _, err = unverified.prepare(ctx, t, "/tlog/issuance/prepare", nil)
					if err := expectAPIError(err, "POST "+unverified.path("/tlog/issuance/prepare")+" before the challenge is answered", http.StatusConflict, ""); err != nil {
						return err
					}
					_, err = unverified.submit(ctx, t, entry)
					return expectAPIError(err, "POST "+unverified.path("/tlog/events")+" before the challenge is answered", http.StatusConflict, "")
				},
			},
			{
				Name: "unknown-agent",
				Run: func(ctx context.Context, t *conformance.Target) error {
					for _, suffix := range []string{"/tlog/issuance/prepare", "/tlog/events"} {
						path := unknownAgentPath(suffix)
						_, _, _, err := requestBytes(ctx, t, http.MethodPost, path, entry, "conformance-unknown")
						if err := expectAPIError(err, "POST "+path, http.StatusNotFound, ""); err != nil {
							return err
						}
					}
					return nil
				},
			},
		},
	}
}
