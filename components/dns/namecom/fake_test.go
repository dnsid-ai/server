// Copyright 2026 Known Systems AI, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package namecom_test

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// The credentials the fake accepts.
const (
	username = "operator"
	token    = "s3cret-token-value"
)

// fakePageSize is the most records the fake returns in one page, so every
// list with more than a few records is paged.
const fakePageSize = 3

// fakeRecord is a record as the Name.com CORE v1 API spells it.
type fakeRecord struct {
	ID         int    `json:"id"`
	DomainName string `json:"domainName"`
	Host       string `json:"host"`
	FQDN       string `json:"fqdn"`
	Type       string `json:"type"`
	Answer     string `json:"answer"`
	TTL        int    `json:"ttl"`
	Priority   int    `json:"priority,omitempty"`
}

// fake is an in-process Name.com CORE v1 API holding domains and their
// records. It refuses what Name.com refuses and counts requests by route.
type fake struct {
	*httptest.Server

	mu       sync.Mutex
	domains  map[string][]fakeRecord
	nextID   int
	requests map[string]int
	// fail, when set, gives a status to answer a request with instead of
	// serving it.
	fail func(r *http.Request) int
}

func newFake(t *testing.T, domains ...string) *fake {
	t.Helper()
	f := &fake{domains: make(map[string][]fakeRecord), requests: make(map[string]int)}
	for _, d := range domains {
		f.domains[d] = nil
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /core/v1/domains/{domain}", f.getDomain)
	mux.HandleFunc("GET /core/v1/domains/{domain}/records", f.listRecords)
	mux.HandleFunc("POST /core/v1/domains/{domain}/records", f.createRecord)
	mux.HandleFunc("PUT /core/v1/domains/{domain}/records/{id}", f.updateRecord)
	mux.HandleFunc("DELETE /core/v1/domains/{domain}/records/{id}", f.deleteRecord)
	f.Server = httptest.NewServer(f.guard(mux))
	t.Cleanup(f.Close)
	return f
}

// guard counts the request, checks the credentials and the body's type,
// and applies fail.
func (f *fake) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.requests[route(r)]++
		fail := f.fail
		f.mu.Unlock()
		if user, pass, ok := r.BasicAuth(); !ok || user != username || pass != token {
			answer(w, http.StatusUnauthorized, map[string]string{"message": "Unauthorized"})
			return
		}
		if (r.Method == http.MethodPost || r.Method == http.MethodPut) && r.Header.Get("Content-Type") != "application/json" {
			answer(w, http.StatusUnsupportedMediaType, map[string]string{"message": "Unsupported Media Type"})
			return
		}
		if fail != nil {
			if status := fail(r); status != 0 {
				answer(w, status, map[string]string{"message": http.StatusText(status)})
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// route is the request's method and path with the domain and id left out,
// such as "GET records".
func route(r *http.Request) string {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/core/v1/domains/"), "/")
	if len(parts) == 1 {
		return r.Method + " domain"
	}
	return r.Method + " records"
}

// count is the number of requests to route.
func (f *fake) count(route string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests[route]
}

// counts returns a copy of the requests counted by route.
func (f *fake) counts() map[string]int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return maps.Clone(f.requests)
}

// reset forgets the requests counted so far.
func (f *fake) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	clear(f.requests)
}

// add stores a record the operator wrote, as Name.com's own panel would.
func (f *fake) add(domain, host, rrtype, answer string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextID++
	f.domains[domain] = append(f.domains[domain], f.record(domain, fakeRecord{ID: f.nextID, Host: host, Type: rrtype, Answer: answer, TTL: 300}))
}

// records returns a copy of the domain's records.
func (f *fake) records(domain string) []fakeRecord {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.domains[domain])
}

func (f *fake) record(domain string, r fakeRecord) fakeRecord {
	r.DomainName = domain
	r.FQDN = domain + "."
	if r.Host != "" {
		r.FQDN = r.Host + "." + domain + "."
	}
	return r
}

func answer(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// resolve is the domain held at or above name, as Name.com answers a
// path naming a host in a domain for the domain itself.
func (f *fake) resolve(name string) string {
	for d := range f.domains {
		if name == d || strings.HasSuffix(name, "."+d) {
			return d
		}
	}
	return name
}

func notFound(w http.ResponseWriter) {
	answer(w, http.StatusNotFound, map[string]string{"message": "Not Found"})
}

func (f *fake) getDomain(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	domain := f.resolve(r.PathValue("domain"))
	if _, ok := f.domains[domain]; !ok {
		notFound(w)
		return
	}
	answer(w, http.StatusOK, map[string]string{"domainName": domain})
}

func (f *fake) listRecords(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	records, ok := f.domains[f.resolve(r.PathValue("domain"))]
	if !ok {
		notFound(w)
		return
	}
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	page = max(page, 1)
	perPage, _ := strconv.Atoi(r.URL.Query().Get("perPage"))
	perPage = min(max(perPage, 1), fakePageSize)
	start := min((page-1)*perPage, len(records))
	end := min(start+perPage, len(records))
	body := map[string]any{"records": records[start:end]}
	if end < len(records) {
		body["nextPage"] = page + 1
	}
	answer(w, http.StatusOK, body)
}

func (f *fake) createRecord(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	domain := f.resolve(r.PathValue("domain"))
	if _, ok := f.domains[domain]; !ok {
		notFound(w)
		return
	}
	var in fakeRecord
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		answer(w, http.StatusBadRequest, map[string]string{"message": err.Error()})
		return
	}
	in.ID = 0
	if msg := f.refuse(domain, in); msg != "" {
		answer(w, http.StatusBadRequest, map[string]string{"message": msg})
		return
	}
	f.nextID++
	in.ID = f.nextID
	in = f.record(domain, in)
	f.domains[domain] = append(f.domains[domain], in)
	answer(w, http.StatusOK, in)
}

func (f *fake) updateRecord(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	domain := f.resolve(r.PathValue("domain"))
	i := f.find(domain, r.PathValue("id"))
	if i < 0 {
		notFound(w)
		return
	}
	var in fakeRecord
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		answer(w, http.StatusBadRequest, map[string]string{"message": err.Error()})
		return
	}
	in.ID = f.domains[domain][i].ID
	if msg := f.refuse(domain, in); msg != "" {
		answer(w, http.StatusBadRequest, map[string]string{"message": msg})
		return
	}
	in = f.record(domain, in)
	f.domains[domain][i] = in
	answer(w, http.StatusOK, in)
}

func (f *fake) deleteRecord(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	domain := f.resolve(r.PathValue("domain"))
	i := f.find(domain, r.PathValue("id"))
	if i < 0 {
		notFound(w)
		return
	}
	f.domains[domain] = slices.Delete(f.domains[domain], i, i+1)
	answer(w, http.StatusOK, map[string]any{})
}

// find is the index of the record with the id in the domain, or -1.
func (f *fake) find(domain, id string) int {
	n, err := strconv.Atoi(id)
	if err != nil {
		return -1
	}
	return slices.IndexFunc(f.domains[domain], func(r fakeRecord) bool { return r.ID == n })
}

// refuse is Name.com's reason to refuse the record in the domain, or
// empty: a TTL under 300, an unknown type, a TXT over 512 bytes, a CNAME
// target under .test, or a CNAME beside another record at the same host. A record with an ID replaces that record.
func (f *fake) refuse(domain string, in fakeRecord) string {
	if in.TTL < 300 {
		return fmt.Sprintf("ttl %d is below the minimum of 300", in.TTL)
	}
	if !slices.Contains([]string{"A", "AAAA", "ANAME", "CNAME", "MX", "NS", "SRV", "TXT"}, in.Type) {
		return "unknown type " + in.Type
	}
	if in.Type == "TXT" && len(in.Answer) > 512 {
		return "Parameter Value Error - Txt Record Too Large"
	}
	if in.Type == "CNAME" && strings.HasSuffix(strings.TrimSuffix(in.Answer, "."), ".test") {
		return "Answer must be a valid hostname for CNAME records."
	}
	for _, r := range f.domains[domain] {
		if r.ID != in.ID && strings.EqualFold(r.Host, in.Host) && (r.Type == "CNAME" || in.Type == "CNAME") {
			return "a CNAME cannot share a host with another record"
		}
	}
	return ""
}
