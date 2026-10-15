package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/urfave/cli/v3"

	"github.com/dnsid-ai/server/client"
)

// requestTimeout bounds every request: a registry that does not answer is
// reported as unreachable rather than waited on.
const requestTimeout = 30 * time.Second

// apiError is an answer the registry gave that was not the one asked for,
// carrying the stable code and the message of its error document. A
// non-JSON answer still becomes one, with the HTTP status for a code.
type apiError struct {
	Status  int
	Code    string
	Message string
}

func (e *apiError) Error() string { return e.Code + ": " + e.Message }

// unreachableError is a request that got no answer at all: the name did
// not resolve, nothing accepted the connection or the registry did not
// answer in time.
type unreachableError struct {
	Registry string
	Err      error
}

func (e *unreachableError) Error() string {
	return fmt.Sprintf("cannot reach %s: %v", e.Registry, e.Err)
}

func (e *unreachableError) Unwrap() error { return e.Err }

// newClient builds the generated client for the configured registry,
// with the API key as a bearer token when one is set. A missing or
// malformed --registry is a usage error.
func newClient(cfg config) (*client.ClientWithResponses, error) {
	if cfg.registry == "" {
		return nil, cli.Exit("--registry is required (or DNSID_REGISTRY): the origin of the registry's API, such as http://localhost:8080", exitUsage)
	}
	u, err := url.Parse(cfg.registry)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, cli.Exit(fmt.Sprintf("--registry %q must be an http or https origin such as http://localhost:8080", cfg.registry), exitUsage)
	}
	opts := []client.ClientOption{client.WithHTTPClient(&http.Client{Timeout: requestTimeout})}
	if cfg.apiKey != "" {
		opts = append(opts, client.WithRequestEditorFn(func(_ context.Context, req *http.Request) error {
			req.Header.Set("Authorization", "Bearer "+cfg.apiKey)
			return nil
		}))
	}
	c, err := client.NewClientWithResponses(cfg.registry, opts...)
	if err != nil {
		return nil, fmt.Errorf("building the client: %w", err)
	}
	return c, nil
}

// transport classifies an error the generated client returned before it
// had a response. A context the user cancelled is kept as it is so run
// reports an interruption; everything else was a failure to reach the
// registry.
func transport(cfg config, err error) error {
	if errors.Is(err, context.Canceled) {
		return err
	}
	return &unreachableError{Registry: cfg.registry, Err: err}
}

// refusal turns an answer with an unexpected status into an apiError from
// the registry's error document, or from the status and body when the
// answer is not one.
func refusal(status int, body []byte) error {
	var doc client.ErrorResponse
	if err := json.Unmarshal(body, &doc); err == nil && doc.Error != "" {
		return &apiError{Status: status, Code: doc.Error, Message: doc.Message}
	}
	msg := string(bytes.TrimSpace(body))
	if msg == "" {
		msg = http.StatusText(status)
	}
	return &apiError{Status: status, Code: fmt.Sprintf("http_%d", status), Message: msg}
}
