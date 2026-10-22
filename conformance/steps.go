package conformance

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/cucumber/godog"
	dnsid "github.com/dnsid-ai/dnsid-go"
)

// world is the state one scenario's steps share: the agent being played,
// the last request sent and what the target answered to it.
type world struct {
	agent *agent
	// what names the last request, for messages: "GET /health".
	what   string
	status int
	// body is the last answer decoded, nil with bodyErr set when it was
	// not JSON. A scenario decides whether that matters: every document
	// it reads is JSON, so an assertion on a field fails on bodyErr.
	body    map[string]any
	bodyErr error
}

// sent records what the target answered. A transport failure ends the
// step here, named target_unreachable by Target.
func (w *world) sent(what string, status int, raw []byte, err error) error {
	if err != nil {
		return err
	}
	w.what, w.status, w.body, w.bodyErr = what, status, nil, nil
	if err := json.Unmarshal(raw, &w.body); err != nil {
		w.body, w.bodyErr = nil, err
	}
	return nil
}

func (w *world) freshKey() error {
	w.agent = newAgent()
	return nil
}

// read fetches a path under the base URL, for the routes that take no
// agent, such as /health.
func (w *world) read(ctx context.Context, path string) error {
	status, raw, err := TargetFrom(ctx).Get(ctx, path)
	return w.sent("GET "+path, status, raw, err)
}

func (w *world) register(ctx context.Context) error {
	body, err := w.agent.registerBody()
	if err != nil {
		return err
	}
	status, raw, err := TargetFrom(ctx).Post(ctx, registerPath, body)
	if err := w.sent("POST "+registerPath, status, raw, err); err != nil {
		return err
	}
	if status == http.StatusCreated {
		w.agent.id, _ = w.body["id"].(string)
		w.agent.domain, _ = w.body["domain"].(string)
	}
	return nil
}

// registered is the Given that brings the agent to the registered state:
// it registers and fails if the registry did not create the agent, so a
// scenario's own steps start from where they say.
func (w *world) registered(ctx context.Context) error {
	if err := w.register(ctx); err != nil {
		return err
	}
	if err := w.answers(http.StatusCreated); err != nil {
		return err
	}
	if w.agent.domain == "" {
		return fmt.Errorf("%s returned no domain to read the status under", w.what)
	}
	return nil
}

func (w *world) readOwnStatus(ctx context.Context) error {
	return w.readStatus(ctx, w.agent.domain)
}

func (w *world) readStatus(ctx context.Context, fqdn string) error {
	status, raw, err := TargetFrom(ctx).Get(ctx, statusPath(fqdn))
	return w.sent("GET "+statusPath(fqdn), status, raw, err)
}

// fetch gets a document by the URL the registry published it at. Every
// step that reads a document on an agent's or the zone's host goes
// through it.
func (w *world) fetch(ctx context.Context, rawURL string) error {
	status, raw, err := TargetFrom(ctx).Fetch(ctx, rawURL)
	return w.sent("GET "+rawURL, status, raw, err)
}

// fetchOnUnknownHost fetches path on no-such-agent under the zone of the
// registered agent, its name with the first label dropped. Assigned
// names are sixteen hex characters, so nothing is registered there.
func (w *world) fetchOnUnknownHost(ctx context.Context, path string) error {
	_, zone, ok := strings.Cut(w.agent.domain, ".")
	if !ok {
		return fmt.Errorf("the registered domain %q has no zone to name a host under", w.agent.domain)
	}
	return w.fetch(ctx, "https://no-such-agent."+zone+path)
}

// answers checks the status of the last answer. A registration refused
// with the self_managed_disabled code skips the scenario: the target
// lacks what it needs. The code means nothing on any other route, so
// there the refusal is a plain failure like any other.
func (w *world) answers(want int) error {
	if w.status == want {
		return nil
	}
	apiErr := refusal(w.status, w.body)
	if apiErr.Code == codeSelfManagedDisabled && w.what == "POST "+registerPath {
		return fmt.Errorf("%w: %s: %s", godog.ErrSkip, apiErr.Code, apiErr.Message)
	}
	return fmt.Errorf("%s returned %w, want %d", w.what, apiErr, want)
}

// answersWith checks the status, then each row of the table against the
// body: a field path such as protocolStatus.state and a literal value, or
// one of the markers <non-empty>, <normalised> and <as registered>.
func (w *world) answersWith(want int, table *godog.Table) error {
	if err := w.answers(want); err != nil {
		return err
	}
	if w.bodyErr != nil {
		return fmt.Errorf("%s body is not the expected JSON: %w", w.what, w.bodyErr)
	}
	for _, row := range table.Rows {
		if len(row.Cells) != 2 {
			return fmt.Errorf("a row is a field and a value, got %d cells", len(row.Cells))
		}
		if err := w.expect(row.Cells[0].Value, row.Cells[1].Value); err != nil {
			return err
		}
	}
	return nil
}

// refuses checks a refused request: the status is want, the body is the
// reference API's error shape, and the code is the one given, if any.
func (w *world) refuses(want int, code string) error {
	if w.status != want {
		return fmt.Errorf("%s returned HTTP %d, want %d", w.what, w.status, want)
	}
	if w.bodyErr != nil {
		return fmt.Errorf("%s body is not the expected JSON: %w", w.what, w.bodyErr)
	}
	got, _ := w.body["error"].(string)
	if got == "" {
		return fmt.Errorf("%s returned no error code", w.what)
	}
	if code != "" && got != code {
		return fmt.Errorf("%s returned error code %q, want %q", w.what, got, code)
	}
	return nil
}

// field walks a dotted path such as protocolStatus.state through the body.
func (w *world) field(path string) (any, bool) {
	var cur any = w.body
	for _, k := range strings.Split(path, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		if cur, ok = m[k]; !ok {
			return nil, false
		}
	}
	return cur, true
}

// expect checks one field of the body against a literal or a marker.
func (w *world) expect(path, want string) error {
	v, ok := w.field(path)
	s, _ := v.(string)
	note := ""
	switch want {
	case "<non-empty>":
		if !ok || s == "" {
			return fmt.Errorf("%s returned no %s", w.what, path)
		}
		return nil
	case "<normalised>":
		if !ok {
			return fmt.Errorf("%s returned no %s", w.what, path)
		}
		normalized, err := dnsid.NormalizeFQDN(s)
		if err != nil {
			return fmt.Errorf("%s returned %s %q, which is not a valid name: %w", w.what, path, s, err)
		}
		if s != normalized {
			return fmt.Errorf("%s returned %s %q, want its normalized form %q", w.what, path, s, normalized)
		}
		return nil
	case "<as registered>":
		switch path {
		case "id":
			want = w.agent.id
		case "domain":
			want = w.agent.domain
		default:
			return fmt.Errorf("<as registered> applies to id and domain, not %s", path)
		}
		note = " as registered"
	}
	if !ok {
		return fmt.Errorf("%s returned no %s", w.what, path)
	}
	if got := fmt.Sprint(v); got != want {
		return fmt.Errorf("%s returned %s %q, want %q%s", w.what, path, got, want, note)
	}
	return nil
}
