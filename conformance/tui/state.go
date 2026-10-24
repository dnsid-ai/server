package tui

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"

	"github.com/dnsid-ai/server/conformance"
)

// Snapshot is the registry's state as it reports it at one moment: the
// routes and documents of Endpoints, and the agent's record when the
// record route answered one.
type Snapshot struct {
	Taken time.Time
	// Agent is the name the snapshot was read for, "" when no agent has
	// been registered yet, in which case only the routes that take no
	// agent are read.
	Agent     string
	Endpoints []Endpoint
	Record    *Record
}

// Endpoint is one route or hosted document and what it answered.
type Endpoint struct {
	// Name is the spec tag the record names the document by (ku, ek, su,
	// lr) or the route (health, version, status, record).
	Name   string
	Method string
	// URL is the URL as the registry published it or as requested.
	URL string
	// Host is the Host header the request carried when it differs from
	// the URL's, as a fetch of a published document does.
	Host   string
	Status int
	Header http.Header
	Body   []byte
	// Err is set when the request could not be made or answered.
	Err error
}

// Record is the agent's _dnsid record as the record route reports it:
// the canonical TXT value and its tags, parsed with dnsid-go.
type Record struct {
	TXT  string
	Tags map[string]string
	// Err is set when dnsid-go could not parse the TXT value.
	Err error
}

// StateSource reads the registry's state for the state view. HTTPSource
// is the default; an in-process registry could satisfy it without the
// runner importing one.
type StateSource interface {
	Snapshot(ctx context.Context, agent string) Snapshot
}

// HTTPSource reads the state through the registry's own HTTP surface, as
// the steps do: the health and version routes, the agent's status, the
// documents the status names under publication_config, and the record
// route. Its Target is separate from the steps', so these requests are
// not recorded as a step's.
type HTTPSource struct {
	Target *conformance.Target
}

// The reference API's routes, as this package sees them.
const (
	healthPath   = "/health"
	versionPath  = "/version"
	agentsPath   = "/api/v1/agent/"
	logRefScheme = "c2sp-tlog:"
)

// Snapshot reads the state for agent, "" for none.
func (s *HTTPSource) Snapshot(ctx context.Context, agent string) Snapshot {
	snap := Snapshot{Taken: time.Now(), Agent: agent}
	snap.get(ctx, "health", healthPath, s.Target.Get)
	snap.get(ctx, "version", versionPath, s.Target.Get)
	if agent == "" {
		return snap
	}
	status := snap.get(ctx, "status", agentsPath+url.PathEscape(agent)+"/status", s.Target.Get)
	var detail struct {
		Publication struct {
			KU     string `json:"ku_url"`
			EK     string `json:"ek_url"`
			SU     string `json:"status_url"`
			LogRef string `json:"log_ref"`
		} `json:"publication_config"`
	}
	if status.Status == http.StatusOK {
		_ = json.Unmarshal(status.Body, &detail)
	}
	pub := detail.Publication
	if pub.KU != "" {
		snap.get(ctx, "ku", pub.KU, s.Target.Fetch)
	}
	var signingKid string
	if pub.EK != "" {
		ek := snap.get(ctx, "ek", pub.EK, s.Target.Fetch)
		signingKid = firstKid(ek.Body)
	}
	if pub.SU != "" {
		snap.get(ctx, "su", pub.SU, s.Target.Fetch)
	}
	if base, ok := strings.CutPrefix(pub.LogRef, logRefScheme); ok {
		snap.get(ctx, "lr", strings.TrimRight(base, "/")+"/checkpoint", s.Target.Fetch)
	}
	body, _ := json.Marshal(map[string]string{"signingKid": signingKid})
	recordPath := agentsPath + url.PathEscape(agent) + "/record"
	st, hdr, raw, err := s.Target.Post(ctx, recordPath, body)
	record := Endpoint{Name: "record", Method: http.MethodPost, URL: s.Target.BaseURL + recordPath, Status: st, Header: hdr, Body: raw, Err: err}
	snap.Endpoints = append(snap.Endpoints, record)
	if st == http.StatusOK {
		snap.Record = parseRecord(raw)
	}
	return snap
}

// get reads one route or document through fetch, Target.Get for a path
// under the base URL or Target.Fetch for a published URL, and appends it.
func (s *Snapshot) get(ctx context.Context, name, target string, fetch func(context.Context, string) (int, http.Header, []byte, error)) Endpoint {
	status, hdr, body, err := fetch(ctx, target)
	ep := Endpoint{Name: name, Method: http.MethodGet, URL: target, Status: status, Header: hdr, Body: body, Err: err}
	if u, perr := url.Parse(target); perr == nil && u.Host != "" {
		ep.Host = u.Host
	}
	s.Endpoints = append(s.Endpoints, ep)
	return ep
}

// firstKid returns the kid of the first signing key of a JWKS body, or
// "" when the body is not one.
func firstKid(body []byte) string {
	set, err := dnsid.ParseJWKS(body)
	if err != nil {
		return ""
	}
	if keys := set.SigningKeys(); len(keys) > 0 {
		return keys[0].Kid()
	}
	return ""
}

// parseRecord reads the record route's answer: the canonical TXT value
// under canonicalContent, parsed with dnsid-go into its tags.
func parseRecord(body []byte) *Record {
	var resp struct {
		Canonical string `json:"canonicalContent"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return &Record{Err: err}
	}
	rec := &Record{TXT: resp.Canonical}
	parsed, err := dnsid.ParseUnsignedCanonical(resp.Canonical)
	if err != nil {
		rec.Err = err
		return rec
	}
	rec.Tags = parsed.Tags()
	return rec
}
