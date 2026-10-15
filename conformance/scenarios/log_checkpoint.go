package scenarios

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"strings"

	"golang.org/x/mod/sumdb/note"

	"github.com/dnsid-ai/server/conformance"
)

// logCheckpoint fetches the log's policy and checkpoint the way a relying
// party does. It checks that the checkpoint is a signed note by the key
// the policy names, for the origin the log URL implies, with a well-formed
// tree size and root. It appends nothing, so an empty log passes.
func logCheckpoint() *conformance.Scenario {
	var (
		prefix   string
		verifier note.Verifier
		raw      []byte
		text     string
		body     checkpointBody
	)
	return &conformance.Scenario{
		ID:      "log-checkpoint",
		Suite:   conformance.SuiteSpec,
		SpecRef: "8.1",
		Tags:    []string{conformance.TagRequired},
		Steps: []conformance.Step{
			{
				Name: "fetch-policy",
				Run: func(ctx context.Context, t *conformance.Target) error {
					var err error
					if prefix, err = logURL(ctx, t); err != nil {
						return err
					}
					resp, err := t.GetURL(ctx, prefix+logPolicyPath)
					if err != nil {
						return err
					}
					if resp.Status == http.StatusNotFound {
						return conformance.Preconditionf(CodeLogPolicyUnavailable, "GET %s returned 404: the target publishes no log policy, so there is no key to verify the checkpoint against", prefix+logPolicyPath)
					}
					if resp.Status != http.StatusOK {
						return fmt.Errorf("GET %s returned %d, want 200", prefix+logPolicyPath, resp.Status)
					}
					verifier, err = logKeyFromPolicy(resp.Body)
					return err
				},
			},
			{
				Name: "fetch-checkpoint",
				Run: func(ctx context.Context, t *conformance.Target) error {
					resp, err := getLogResource(ctx, t, prefix+logCheckpointPath, http.StatusOK, checkpointMediaType)
					if err != nil {
						return err
					}
					raw = resp.Body
					return nil
				},
			},
			{
				Name: "signature-verifies",
				Run: func(context.Context, *conformance.Target) error {
					n, err := note.Open(raw, note.VerifierList(verifier))
					if err != nil {
						return fmt.Errorf("checkpoint does not verify as a note signed by the policy's log key %s: %w", verifier.Name(), err)
					}
					text = n.Text
					return nil
				},
			},
			{
				Name: "origin-matches-log-url",
				Run: func(context.Context, *conformance.Target) error {
					var err error
					if body, err = parseCheckpointBody(text); err != nil {
						return err
					}
					want, err := originFromLogURL(prefix)
					if err != nil {
						return err
					}
					if body.Origin != want {
						return fmt.Errorf("checkpoint origin = %q, want %q, which a verifier derives from the log URL %s", body.Origin, want, prefix)
					}
					return nil
				},
			},
			{
				Name: "size-and-root",
				Run: func(context.Context, *conformance.Target) error {
					if body.Size != 0 {
						return nil
					}
					if empty := sha256.Sum256(nil); !bytes.Equal(body.Root, empty[:]) {
						return fmt.Errorf("checkpoint has tree size 0 but root %x, want the empty tree hash %x", body.Root, empty)
					}
					return nil
				},
			},
		},
	}
}

// logKeyFromPolicy reads the one "log <verifier key>" line of a tlog-policy
// document and returns its verifier. The document must also name a quorum;
// witnesses and groups are accepted and ignored, since a relying party
// without witness keys of its own cannot check cosignatures.
func logKeyFromPolicy(doc []byte) (note.Verifier, error) {
	var verifier note.Verifier
	var quorum bool
	for i, line := range strings.Split(string(doc), "\n") {
		if j := strings.IndexByte(line, '#'); j >= 0 {
			line = line[:j]
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "log":
			if len(fields) < 2 {
				return nil, fmt.Errorf("policy line %d: log needs a verifier key", i+1)
			}
			if verifier != nil {
				return nil, fmt.Errorf("policy line %d: a second log key; a verification policy names exactly one", i+1)
			}
			v, err := note.NewVerifier(fields[1])
			if err != nil {
				return nil, fmt.Errorf("policy line %d: log key %q is not a signed-note verifier key: %w", i+1, fields[1], err)
			}
			verifier = v
		case "quorum":
			quorum = true
		case "witness", "group":
		default:
			return nil, fmt.Errorf("policy line %d: unknown directive %q", i+1, fields[0])
		}
	}
	switch {
	case verifier == nil:
		return nil, fmt.Errorf("policy names no log key:\n%s", doc)
	case !quorum:
		return nil, fmt.Errorf("policy names no quorum:\n%s", doc)
	}
	return verifier, nil
}
