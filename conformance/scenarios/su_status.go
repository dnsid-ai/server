package scenarios

import (
	"context"
	"encoding/json"
	"fmt"
	"mime"
	"net/http"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"

	"github.com/dnsid-ai/server/conformance"
)

// clockSkew is how far in the future a lastTransitionAt can be before it
// is wrong rather than a clock difference between the runner and the
// registry.
const clockSkew = 5 * time.Minute

// publishedRecord resolves the agent's record through the target and
// parses it with dnsid-go, which is the first step of every spec scenario
// that follows a URL in it.
func publishedRecord(ctx context.Context, t *conformance.Target) (*dnsid.TXTRecord, error) {
	txt, err := t.AgentRecord(ctx)
	if err != nil {
		return nil, err
	}
	rec, err := dnsid.ParseTXTRecord(txt)
	if err != nil {
		return nil, fmt.Errorf("the record at _dnsid.%s, %q, is not a _dnsid record dnsid-go parses: %w", t.AgentFQDN, txt, err)
	}
	return rec, nil
}

// suStatus reads the status document the agent's record names in su, the
// way dnsid-go's verifier does. It checks the document says what the
// draft requires: the agent's current lifecycle state, when it last
// changed, and a reason code when it is REVOKED. Any of the six states
// passes;
// which one the agent is in is the registry's business.
func suStatus() *conformance.Scenario {
	var (
		rec  *dnsid.TXTRecord
		body []byte
	)
	return &conformance.Scenario{
		ID:      "su-status",
		Suite:   conformance.SuiteSpec,
		SpecRef: "7.3",
		Tags:    []string{conformance.TagRequired},
		Steps: []conformance.Step{
			{
				Name: "resolve-record",
				Run: func(ctx context.Context, t *conformance.Target) error {
					var err error
					if rec, err = publishedRecord(ctx, t); err != nil {
						return err
					}
					if _, err := parseRecordURL(rec.StatusURI); err != nil {
						return fmt.Errorf("su: %w", err)
					}
					return nil
				},
			},
			{
				Name: "fetch-status",
				Run: func(ctx context.Context, t *conformance.Target) error {
					resp, err := t.GetPublished(ctx, rec.StatusURI)
					if err != nil {
						return err
					}
					if resp.Status != http.StatusOK {
						return fmt.Errorf("GET %s returned %d, want 200", rec.StatusURI, resp.Status)
					}
					if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || mt != "application/json" {
						return fmt.Errorf("GET %s: Content-Type = %q, want application/json", rec.StatusURI, resp.Header.Get("Content-Type"))
					}
					body = resp.Body
					return nil
				},
			},
			{
				Name: "valid-status",
				Run: func(context.Context, *conformance.Target) error {
					var status dnsid.AgentStatus
					if err := json.Unmarshal(body, &status); err != nil {
						return fmt.Errorf("GET %s: body %q is not a status document: %w", rec.StatusURI, body, err)
					}
					if err := status.Validate(); err != nil {
						return fmt.Errorf("GET %s: dnsid-go rejects the status document %s: %w", rec.StatusURI, body, err)
					}
					if status.LastTransitionAt.After(time.Now().Add(clockSkew)) {
						return fmt.Errorf("GET %s: lastTransitionAt %s is in the future", rec.StatusURI, status.LastTransitionAt.Format(time.RFC3339))
					}
					return nil
				},
			},
		},
	}
}
