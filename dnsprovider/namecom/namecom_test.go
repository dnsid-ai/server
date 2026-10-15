package namecom_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dnsid-ai/server/dnsprovider/namecom"
	"github.com/dnsid-ai/server/dnsprovidertest"
	"github.com/dnsid-ai/server/registry"
)

const (
	domain   = "example.test"
	username = "operator"
	token    = "s3cret"
)

func TestProvider(t *testing.T) {
	dnsprovidertest.Run(t, func(t *testing.T) registry.DNSProvider {
		return newProvider(t, newFake(t))
	})
}

func TestRequests(t *testing.T) {
	list := request{Method: http.MethodGet, Path: "/v4/domains/example.test/records?page=1&perPage=1000"}
	list2 := request{Method: http.MethodGet, Path: "/v4/domains/example.test/records?page=2&perPage=1000"}
	existing := namecom.Record{ID: 7, Host: "_dnsid.agent", Type: "TXT", Answer: "v=dnsid1;old", TTL: 300}
	// stored is a record as the fake lists it back, with the fields the
	// API fills in.
	stored := func(r namecom.Record) namecom.Record {
		r.DomainName = domain
		r.FQDN = r.Host + "." + domain + "."
		return r
	}
	tests := []struct {
		name    string
		before  []namecom.Record
		ttl     time.Duration
		call    func(ctx context.Context, p *namecom.Provider) error
		wantErr error
		want    []request
		after   []namecom.Record
	}{
		{
			name: "publish posts a TXT record at _dnsid.<agent> with the default TTL",
			call: func(ctx context.Context, p *namecom.Provider) error {
				return p.PublishRecord(ctx, "Agent.Example.Test.", "v=dnsid1;new")
			},
			want: []request{list, {
				Method: http.MethodPost, Path: "/v4/domains/example.test/records",
				Body: `{"host":"_dnsid.agent","type":"TXT","answer":"v=dnsid1;new","ttl":300}`,
			}},
			after: []namecom.Record{{ID: 1, DomainName: domain, Host: "_dnsid.agent", FQDN: "_dnsid.agent.example.test.", Type: "TXT", Answer: "v=dnsid1;new", TTL: 300}},
		},
		{
			name: "publish with a configured TTL",
			ttl:  time.Hour,
			call: func(ctx context.Context, p *namecom.Provider) error {
				return p.PublishRecord(ctx, "agent.example.test", "v=dnsid1;new")
			},
			want: []request{list, {
				Method: http.MethodPost, Path: "/v4/domains/example.test/records",
				Body: `{"host":"_dnsid.agent","type":"TXT","answer":"v=dnsid1;new","ttl":3600}`,
			}},
			after: []namecom.Record{{ID: 1, DomainName: domain, Host: "_dnsid.agent", FQDN: "_dnsid.agent.example.test.", Type: "TXT", Answer: "v=dnsid1;new", TTL: 3600}},
		},
		{
			name: "publish on the domain itself is the apex _dnsid host",
			call: func(ctx context.Context, p *namecom.Provider) error {
				return p.PublishRecord(ctx, "example.test", "v=dnsid1;new")
			},
			want: []request{list, {
				Method: http.MethodPost, Path: "/v4/domains/example.test/records",
				Body: `{"host":"_dnsid","type":"TXT","answer":"v=dnsid1;new","ttl":300}`,
			}},
			after: []namecom.Record{{ID: 1, DomainName: domain, Host: "_dnsid", FQDN: "_dnsid.example.test.", Type: "TXT", Answer: "v=dnsid1;new", TTL: 300}},
		},
		{
			name:   "publish over an existing record is refused after the list",
			before: []namecom.Record{existing},
			call: func(ctx context.Context, p *namecom.Provider) error {
				return p.PublishRecord(ctx, "agent.example.test", "v=dnsid1;new")
			},
			wantErr: registry.ErrAlreadyExists,
			want:    []request{list},
			after:   []namecom.Record{stored(existing)},
		},
		{
			name:   "update puts the record found",
			before: []namecom.Record{existing},
			call: func(ctx context.Context, p *namecom.Provider) error {
				return p.UpdateRecord(ctx, "agent.example.test", "v=dnsid1;new")
			},
			want: []request{list, {
				Method: http.MethodPut, Path: "/v4/domains/example.test/records/7",
				Body: `{"host":"_dnsid.agent","type":"TXT","answer":"v=dnsid1;new","ttl":300}`,
			}},
			after: []namecom.Record{{ID: 7, DomainName: domain, Host: "_dnsid.agent", FQDN: "_dnsid.agent.example.test.", Type: "TXT", Answer: "v=dnsid1;new", TTL: 300}},
		},
		{
			name: "update without a record is refused after the list",
			call: func(ctx context.Context, p *namecom.Provider) error {
				return p.UpdateRecord(ctx, "agent.example.test", "v=dnsid1;new")
			},
			wantErr: registry.ErrNotFound,
			want:    []request{list},
		},
		{
			name:   "remove deletes the record found",
			before: []namecom.Record{existing},
			call: func(ctx context.Context, p *namecom.Provider) error {
				return p.RemoveRecord(ctx, "agent.example.test")
			},
			want: []request{list, {Method: http.MethodDelete, Path: "/v4/domains/example.test/records/7"}},
		},
		{
			name: "other records at the host or other hosts are not the agent's",
			before: []namecom.Record{
				{ID: 1, Host: "_dnsid.agent", Type: "CNAME", Answer: "elsewhere.example.test.", TTL: 300},
				{ID: 2, Host: "_dnsid.agent.other", Type: "TXT", Answer: "v=dnsid1;other", TTL: 300},
				{ID: 3, Host: "agent", Type: "A", Answer: "192.0.2.1", TTL: 300},
			},
			call: func(ctx context.Context, p *namecom.Provider) error {
				return p.RemoveRecord(ctx, "agent.example.test")
			},
			wantErr: registry.ErrNotFound,
			want:    []request{list, list2},
			after: []namecom.Record{
				stored(namecom.Record{ID: 1, Host: "_dnsid.agent", Type: "CNAME", Answer: "elsewhere.example.test.", TTL: 300}),
				stored(namecom.Record{ID: 2, Host: "_dnsid.agent.other", Type: "TXT", Answer: "v=dnsid1;other", TTL: 300}),
				stored(namecom.Record{ID: 3, Host: "agent", Type: "A", Answer: "192.0.2.1", TTL: 300}),
			},
		},
		{
			name: "update with duplicates keeps exactly one",
			before: []namecom.Record{
				{ID: 7, Host: "_dnsid.agent", Type: "TXT", Answer: "v=dnsid1;old", TTL: 300},
				{ID: 8, Host: "_DNSID.agent", Type: "txt", Answer: "v=dnsid1;older", TTL: 300},
			},
			call: func(ctx context.Context, p *namecom.Provider) error {
				return p.UpdateRecord(ctx, "agent.example.test", "v=dnsid1;new")
			},
			want: []request{list, {
				Method: http.MethodPut, Path: "/v4/domains/example.test/records/7",
				Body: `{"host":"_dnsid.agent","type":"TXT","answer":"v=dnsid1;new","ttl":300}`,
			}, {Method: http.MethodDelete, Path: "/v4/domains/example.test/records/8"}},
			after: []namecom.Record{{ID: 7, DomainName: domain, Host: "_dnsid.agent", FQDN: "_dnsid.agent.example.test.", Type: "TXT", Answer: "v=dnsid1;new", TTL: 300}},
		},
		{
			name: "remove with duplicates deletes them all",
			before: []namecom.Record{
				{ID: 7, Host: "_dnsid.agent", Type: "TXT", Answer: "v=dnsid1;old", TTL: 300},
				{ID: 8, Host: "_dnsid.agent", Type: "TXT", Answer: "v=dnsid1;older", TTL: 300},
			},
			call: func(ctx context.Context, p *namecom.Provider) error {
				return p.RemoveRecord(ctx, "agent.example.test")
			},
			want: []request{list,
				{Method: http.MethodDelete, Path: "/v4/domains/example.test/records/7"},
				{Method: http.MethodDelete, Path: "/v4/domains/example.test/records/8"},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFake(t)
			for _, r := range tt.before {
				f.put(r)
			}
			p := newProvider(t, f)
			p.TTL = tt.ttl
			err := tt.call(t.Context(), p)
			if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Fatalf("got %v, want %v", err, tt.wantErr)
			}
			if tt.wantErr == nil && err != nil {
				t.Fatal(err)
			}
			if got := f.requests(); !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("requests\n got %+v\nwant %+v", got, tt.want)
			}
			if got := f.list(); !reflect.DeepEqual(got, tt.after) {
				t.Fatalf("records after\n got %+v\nwant %+v", got, tt.after)
			}
		})
	}
}

func TestPaging(t *testing.T) {
	f := newFake(t)
	for i := range 2 * fakePageSize {
		f.put(namecom.Record{Host: "other" + strconv.Itoa(i), Type: "TXT", Answer: "x", TTL: 300})
	}
	f.put(namecom.Record{Host: "_dnsid.agent", Type: "TXT", Answer: "v=dnsid1;old", TTL: 300})
	p := newProvider(t, f)
	if err := p.UpdateRecord(t.Context(), "agent.example.test", "v=dnsid1;new"); err != nil {
		t.Fatalf("UpdateRecord: %v", err)
	}
	var pages []string
	for _, r := range f.requests() {
		if r.Method == http.MethodGet {
			pages = append(pages, r.Path)
		}
	}
	want := []string{
		"/v4/domains/example.test/records?page=1&perPage=1000",
		"/v4/domains/example.test/records?page=2&perPage=1000",
		"/v4/domains/example.test/records?page=3&perPage=1000",
	}
	if !reflect.DeepEqual(pages, want) {
		t.Fatalf("list pages\n got %v\nwant %v", pages, want)
	}
}

func TestOutsideDomain(t *testing.T) {
	f := newFake(t)
	p := newProvider(t, f)
	err := p.PublishRecord(t.Context(), "agent.other.test", "v=dnsid1")
	if err == nil || errors.Is(err, registry.ErrNotFound) || errors.Is(err, registry.ErrAlreadyExists) {
		t.Fatalf("PublishRecord outside the domain = %v, want a configuration error", err)
	}
	if n := len(f.requests()); n != 0 {
		t.Fatalf("sent %d requests, want none", n)
	}
}

func TestMisconfigured(t *testing.T) {
	f := newFake(t)
	tests := []struct {
		name string
		p    *namecom.Provider
	}{
		{"no credentials", &namecom.Provider{Client: f.server.Client(), BaseURL: f.server.URL + "/v4", Domain: domain}},
		{"no domain", &namecom.Provider{Client: f.server.Client(), BaseURL: f.server.URL + "/v4", Username: username, Token: token}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.p.PublishRecord(t.Context(), "agent.example.test", "v=dnsid1"); err == nil {
				t.Fatal("PublishRecord succeeded on a misconfigured provider")
			}
		})
	}
}

func TestAPIError(t *testing.T) {
	f := newFake(t)
	tests := []struct {
		name       string
		p          *namecom.Provider
		fail       int
		wantStatus int
	}{
		{"wrong token", &namecom.Provider{Client: f.server.Client(), BaseURL: f.server.URL + "/v4", Username: username, Token: "wrong", Domain: domain}, 0, http.StatusUnauthorized},
		{"server error", newProvider(t, f), http.StatusInternalServerError, http.StatusInternalServerError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f.fail = tt.fail
			err := tt.p.PublishRecord(t.Context(), "agent.example.test", "v=dnsid1")
			var apiErr *namecom.APIError
			if !errors.As(err, &apiErr) {
				t.Fatalf("got %v, want an *APIError", err)
			}
			if apiErr.Status != tt.wantStatus {
				t.Fatalf("status = %d, want %d", apiErr.Status, tt.wantStatus)
			}
			if apiErr.Message == "" {
				t.Fatalf("message empty in %v", err)
			}
		})
	}
}

func newProvider(t *testing.T, f *fake) *namecom.Provider {
	t.Helper()
	return &namecom.Provider{
		Client:   f.server.Client(),
		BaseURL:  f.server.URL + "/v4",
		Username: username,
		Token:    token,
		Domain:   domain,
	}
}

type request struct {
	Method, Path, Body string
}

// fakePageSize is how many records a list page of the fake holds, small
// so a test exercises paging.
const fakePageSize = 2

// fake is the Name.com v4 records API for one domain: list with paging,
// create, update and delete, behind basic authentication. It records the
// requests it receives.
type fake struct {
	server *httptest.Server
	mu     sync.Mutex
	next   int64
	recs   []namecom.Record
	reqs   []request
	fail   int // when not zero, every request fails with this status
}

func newFake(t *testing.T) *fake {
	t.Helper()
	f := &fake{}
	f.server = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fake) put(r namecom.Record) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.ID == 0 {
		f.next++
		r.ID = f.next
	} else {
		f.next = max(f.next, r.ID)
	}
	r.DomainName = domain
	r.FQDN = r.Host + "." + domain + "."
	if i := slices.IndexFunc(f.recs, func(x namecom.Record) bool { return x.ID == r.ID }); i >= 0 {
		f.recs[i] = r
		return
	}
	f.recs = append(f.recs, r)
}

func (f *fake) list() []namecom.Record {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.recs) == 0 {
		return nil
	}
	return slices.Clone(f.recs)
}

func (f *fake) requests() []request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.reqs)
}

func (f *fake) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.reqs = append(f.reqs, request{Method: r.Method, Path: r.URL.RequestURI(), Body: string(body)})
	f.mu.Unlock()

	fail := func(status int, msg string) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"message": msg, "details": "fake"})
	}
	if u, p, ok := r.BasicAuth(); !ok || u != username || p != token {
		fail(http.StatusUnauthorized, "Unauthenticated")
		return
	}
	if f.fail != 0 {
		fail(f.fail, "failing on request")
		return
	}
	if r.Header.Get("Accept") != "application/json" {
		fail(http.StatusNotAcceptable, "Accept must be application/json")
		return
	}
	prefix := "/v4/domains/" + domain + "/records"
	rest, ok := strings.CutPrefix(r.URL.Path, prefix)
	if !ok {
		fail(http.StatusNotFound, "Not Found")
		return
	}
	var in namecom.Record
	if len(body) > 0 {
		if r.Header.Get("Content-Type") != "application/json" {
			fail(http.StatusUnsupportedMediaType, "Content-Type must be application/json")
			return
		}
		if err := json.Unmarshal(body, &in); err != nil {
			fail(http.StatusBadRequest, "Invalid JSON")
			return
		}
	}
	switch {
	case rest == "" && r.Method == http.MethodGet:
		f.servePage(w, r)
	case rest == "" && r.Method == http.MethodPost:
		f.put(in)
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(f.list()[len(f.list())-1])
	case strings.HasPrefix(rest, "/"):
		id, err := strconv.ParseInt(rest[1:], 10, 64)
		if err != nil {
			fail(http.StatusBadRequest, "Invalid ID")
			return
		}
		f.serveRecord(w, r, id, in)
	default:
		fail(http.StatusNotFound, "Not Found")
	}
}

func (f *fake) servePage(w http.ResponseWriter, r *http.Request) {
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	page = max(page, 1)
	recs := f.list()
	from := min((page-1)*fakePageSize, len(recs))
	to := min(from+fakePageSize, len(recs))
	out := map[string]any{"records": recs[from:to]}
	if to < len(recs) {
		out["nextPage"] = page + 1
	}
	_ = json.NewEncoder(w).Encode(out)
}

func (f *fake) serveRecord(w http.ResponseWriter, r *http.Request, id int64, in namecom.Record) {
	f.mu.Lock()
	i := slices.IndexFunc(f.recs, func(x namecom.Record) bool { return x.ID == id })
	f.mu.Unlock()
	if i < 0 {
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]string{"message": "Not Found", "details": "record not found"})
		return
	}
	switch r.Method {
	case http.MethodPut:
		in.ID = id
		f.put(in)
		_ = json.NewEncoder(w).Encode(in)
	case http.MethodDelete:
		f.mu.Lock()
		f.recs = slices.Delete(f.recs, i, i+1)
		f.mu.Unlock()
		_, _ = w.Write([]byte("{}"))
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}
