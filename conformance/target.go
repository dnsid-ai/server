package conformance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// Target is the registry under test and the client the steps reach it
// with. Every field is set from the runner's flags; nothing in it is
// specific to one operator.
type Target struct {
	// BaseURL is the reference API's origin, such as http://localhost:8080.
	// Empty when the runner has only an agent name and a resolver.
	BaseURL string
	// HTTPClient makes every request. Nil means a client with a short
	// timeout.
	HTTPClient *http.Client
}

// defaultTimeout bounds one request. A registry that takes longer than this
// to answer a health check is as good as unreachable.
const defaultTimeout = 10 * time.Second

func (t *Target) client() *http.Client {
	if t.HTTPClient != nil {
		return t.HTTPClient
	}
	return &http.Client{Timeout: defaultTimeout}
}

// Do sends req and returns the response. A transport failure becomes a
// PreconditionError with CodeTargetUnreachable so a scenario that cannot
// reach the target is reported, not failed. The caller closes the body.
func (t *Target) Do(req *http.Request) (*http.Response, error) {
	resp, err := t.client().Do(req)
	if err != nil {
		if isUnreachable(err) {
			return nil, Preconditionf(CodeTargetUnreachable, "%v", err)
		}
		return nil, err
	}
	return resp, nil
}

// Get fetches path under BaseURL and returns the status and the whole
// body.
func (t *Target) Get(ctx context.Context, path string) (int, []byte, error) {
	if t.BaseURL == "" {
		return 0, nil, Preconditionf(CodeMissingBaseURL, "the scenario needs --base-url")
	}
	url := strings.TrimRight(t.BaseURL, "/") + "/" + strings.TrimLeft(path, "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, nil, err
	}
	resp, err := t.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, nil, fmt.Errorf("reading GET %s body: %w", path, err)
	}
	return resp.StatusCode, body, nil
}

// GetJSON fetches path, asserts the status is wantStatus and decodes the
// body into v. A body that is not JSON is an assertion failure: every
// document this runner reads is JSON.
func (t *Target) GetJSON(ctx context.Context, path string, wantStatus int, v any) error {
	status, body, err := t.Get(ctx, path)
	if err != nil {
		return err
	}
	if status != wantStatus {
		return fmt.Errorf("GET %s returned %d, want %d", path, status, wantStatus)
	}
	if err := json.Unmarshal(body, v); err != nil {
		return fmt.Errorf("GET %s body is not the expected JSON: %w", path, err)
	}
	return nil
}

// isUnreachable reports whether err is a transport failure rather than a
// protocol-level problem: a refused connection, an unresolvable host, a
// timeout or a cancelled context.
func isUnreachable(err error) bool {
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return true
	}
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)
}
