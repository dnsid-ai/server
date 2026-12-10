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

package tui

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"

	"github.com/dnsid-ai/server/conformance"
)

// Snapshot is the registry's state as it reports it at one moment: the
// routes and documents of Endpoints and what the resolver serves for the
// agent.
type Snapshot struct {
	Taken time.Time
	// Agent is the name the snapshot was read for, "" when no agent has
	// been registered yet, in which case only the routes that take no
	// agent are read.
	Agent string
	// State is the agent's state as the status route reports it, or
	// "HTTP n" when the route answered anything but 200; "" without an
	// agent.
	State     string
	Endpoints []Endpoint
	// DNS is what the resolver serves for the agent, nil without a
	// resolver or an agent.
	DNS *DNS
	// TLog is the log the agent's status names, or the last one a status
	// named; nil before any has.
	TLog *TLog
}

// TLog is the transparency log as read at a snapshot: its checkpoint and
// every entry the checkpoint covers, replayed as conformance.ReadLog does.
type TLog struct {
	Origin            string
	Size              uint64
	Witnesses, Quorum int
	// CheckpointErr is why dnsid-go would not accept the checkpoint.
	CheckpointErr error
	Entries       []TLogEntry
	// Err is set when the log could not be read.
	Err error
}

// TLogEntry is one entry of the log. Raw is shared between snapshots
// that read the same entry, since the log only grows.
type TLogEntry struct {
	Index    uint64
	Raw      []byte
	Type     string
	FQDN     string
	StreamID string
	Seq      uint64
	// State is the stream's status after the entry and EventID the
	// entry's event ID, both "" when the replay refused it with ReplayErr.
	State     string
	EventID   string
	ReplayErr error
}

// DNS is the agent's records as the resolver served them at Taken: the
// _dnsid TXT record and the address records at the agent's name.
type DNS struct {
	Resolver string
	Taken    time.Time
	TXT      Lookup
	A        Lookup
	AAAA     Lookup
	CNAME    Lookup
}

// Lookup is one query and its answer: the records found, NotFound when
// the resolver answered with none (NXDOMAIN or no data, which Go's
// resolver does not tell apart), or Err when the lookup did not complete.
type Lookup struct {
	Name     string
	Type     string
	Records  []string
	NotFound bool
	Err      error
}

// Resolver answers the DNS reads of a snapshot. *net.Resolver satisfies
// it, and Target.NetResolver is the one the runner's --resolver names.
type Resolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupIP(ctx context.Context, network, host string) ([]net.IP, error)
	LookupCNAME(ctx context.Context, host string) (string, error)
}

// Endpoint is one route or hosted document and what it answered.
type Endpoint struct {
	// Name is the spec tag the record names the document by (ku, ek, su,
	// lr) or the route (health, version, status).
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

// StateSource reads the registry's state for the state view. HTTPSource
// is the default; an in-process registry could satisfy it without the
// runner importing one.
type StateSource interface {
	Snapshot(ctx context.Context, agent string) Snapshot
}

// HTTPSource reads the state through the registry's own HTTP surface, as
// the steps do: the health and version routes, the status route, and the
// documents it names under record. Its Target is separate from the
// steps', so these requests are not recorded as a step's.
type HTTPSource struct {
	Target *conformance.Target
	// Resolver answers the DNS reads. Nil means the Target's, and no DNS
	// reads when the Target has no resolver.
	Resolver Resolver

	mu sync.Mutex
	// entries are the log's entry bytes as first read, by index, which
	// every later snapshot reuses so each entry is held once.
	entries map[uint64][]byte
	// lr is the last log reference a status named, read again when the
	// status names none, as after a cancel deletes the agent.
	lr string
}

// dnsTimeout bounds the four lookups of one snapshot, since a resolver
// that does not answer would otherwise hold the run for Go's retries.
const dnsTimeout = 5 * time.Second

// The reference API's routes, as this package sees them.
const (
	healthPath  = "/health"
	versionPath = "/version"
	agentsPath  = "/v2/agent/"
)

// Snapshot reads the state for agent, "" for none.
func (s *HTTPSource) Snapshot(ctx context.Context, agent string) Snapshot {
	snap := Snapshot{Taken: time.Now(), Agent: agent}
	snap.get(ctx, "health", healthPath, s.Target.Get)
	snap.get(ctx, "version", versionPath, s.Target.Get)
	if agent == "" {
		return snap
	}
	read := snap.get(ctx, "agent", agentsPath+url.PathEscape(agent)+"/status", s.Target.Get)
	var detail struct {
		State  string `json:"state"`
		Record struct {
			KU string `json:"ku"`
			EK string `json:"ek"`
			SU string `json:"su"`
			LR string `json:"lr"`
		} `json:"record"`
	}
	switch {
	case read.Status == http.StatusOK:
		_ = json.Unmarshal(read.Body, &detail)
		snap.State = detail.State
	case read.Err == nil:
		snap.State = "HTTP " + strconv.Itoa(read.Status)
	default:
		snap.State = "unreachable"
	}
	pub := detail.Record
	if pub.KU != "" {
		snap.get(ctx, "ku", pub.KU, s.Target.Fetch)
	}
	if pub.EK != "" {
		snap.get(ctx, "ek", pub.EK, s.Target.Fetch)
	}
	if pub.SU != "" {
		snap.get(ctx, "su", pub.SU, s.Target.Fetch)
	}
	if ref, err := c2sptlog.ParseReference(pub.LR); err == nil {
		snap.get(ctx, "lr", ref.LogPrefix+"/checkpoint", s.Target.Fetch)
	}
	if lr := s.logRef(pub.LR); lr != "" {
		snap.TLog = s.readTLog(ctx, lr)
	}
	if r := s.resolver(); r != nil {
		snap.DNS = readDNS(ctx, r, s.Target.Resolver, agent)
	}
	return snap
}

// logRef keeps named when a status named a log and returns it, or the
// last one kept when it did not.
func (s *HTTPSource) logRef(named string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := c2sptlog.ParseReference(named); err == nil {
		s.lr = named
	}
	return s.lr
}

// readTLog reads the log lr names and keeps what the tlog tab shows.
func (s *HTTPSource) readTLog(ctx context.Context, lr string) *TLog {
	view, err := conformance.ReadLog(ctx, s.Target, lr)
	if err != nil {
		return &TLog{Err: err}
	}
	return newTLog(view, s.shared)
}

// newTLog copies what the tlog tab shows from view, taking each entry's
// bytes through shared.
func newTLog(view *conformance.LogView, shared func(uint64, []byte) []byte) *TLog {
	l := &TLog{Origin: view.Checkpoint.Origin, Size: view.Checkpoint.Size, Witnesses: view.Witnesses, Quorum: view.Quorum, CheckpointErr: view.CheckpointErr}
	l.Entries = make([]TLogEntry, len(view.Entries))
	for i, e := range view.Entries {
		entry := TLogEntry{Index: e.Index, Raw: shared(e.Index, e.Raw), Type: e.Type, FQDN: e.FQDN, StreamID: e.StreamID, Seq: e.Seq, ReplayErr: e.ReplayErr}
		if e.Head != nil {
			entry.State, entry.EventID = e.Head.State.Status, e.Head.EventID
		}
		l.Entries[i] = entry
	}
	return l
}

// shared returns the bytes an earlier read kept for the entry at index
// when they are the same, and keeps raw otherwise.
func (s *HTTPSource) shared(index uint64, raw []byte) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if kept, ok := s.entries[index]; ok && bytes.Equal(kept, raw) {
		return kept
	}
	if s.entries == nil {
		s.entries = map[uint64][]byte{}
	}
	s.entries[index] = raw
	return raw
}

// resolver is the Resolver the DNS reads go through, nil for none.
func (s *HTTPSource) resolver() Resolver {
	if s.Resolver != nil {
		return s.Resolver
	}
	if r := s.Target.NetResolver(); r != nil {
		return r
	}
	return nil
}

// readDNS asks r for the agent's records: the TXT at _dnsid.<agent> and
// the A, AAAA and CNAME at the agent's name, each absolute so that no
// search list applies. resolver is the address the lookups go to, named
// in an error in place of the one Go's resolver reports.
func readDNS(ctx context.Context, r Resolver, resolver, agent string) *DNS {
	ctx, cancel := context.WithTimeout(ctx, dnsTimeout)
	defer cancel()
	name := strings.TrimSuffix(agent, ".") + "."
	d := &DNS{Resolver: resolver, Taken: time.Now()}
	d.TXT = lookup("_dnsid."+name, "TXT", resolver, func() ([]string, error) {
		return r.LookupTXT(ctx, "_dnsid."+name)
	})
	d.A = lookup(name, "A", resolver, func() ([]string, error) {
		return ipStrings(r.LookupIP(ctx, "ip4", name))
	})
	d.AAAA = lookup(name, "AAAA", resolver, func() ([]string, error) {
		return ipStrings(r.LookupIP(ctx, "ip6", name))
	})
	d.CNAME = lookup(name, "CNAME", resolver, func() ([]string, error) {
		target, err := r.LookupCNAME(ctx, name)
		if err != nil {
			return nil, err
		}
		// Go's resolver answers a name that has address records but no
		// CNAME with the name itself, which is no CNAME record.
		if strings.EqualFold(strings.TrimSuffix(target, "."), strings.TrimSuffix(name, ".")) {
			return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
		}
		return []string{target}, nil
	})
	return d
}

// lookup runs one query and sorts its outcome into records, NotFound or
// an error naming resolver.
func lookup(name, typ, resolver string, query func() ([]string, error)) Lookup {
	l := Lookup{Name: strings.TrimSuffix(name, "."), Type: typ}
	records, err := query()
	var dnsErr *net.DNSError
	switch {
	case err == nil:
		l.Records = records
	case errors.As(err, &dnsErr) && dnsErr.IsNotFound:
		l.NotFound = true
	case errors.As(err, &dnsErr):
		l.Err = fmt.Errorf("through %s: %s", resolver, dnsErr.Err)
	default:
		l.Err = err
	}
	return l
}

func ipStrings(ips []net.IP, err error) ([]string, error) {
	if err != nil {
		return nil, err
	}
	out := make([]string, len(ips))
	for i, ip := range ips {
		out[i] = ip.String()
	}
	return out, nil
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
