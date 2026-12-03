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

package registry

import (
	"context"
	"errors"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

// ErrAgentExists reports a CreateAgent for a name a live agent holds.
var ErrAgentExists = errors.New("registry: agent exists")

// ErrAgentNotFound reports a GetAgent, UpdateAgent or DeleteAgent for an agent the
// store does not hold.
var ErrAgentNotFound = errors.New("registry: agent not found")

// Store is the registry's persistence, defined here because the registry
// is its consumer. It holds agents and groups writes into transactions.
// The sqlite package implements it, and storetest.Run is the contract any
// implementation must pass.
//
// An agent is one registration of a name, identified by its FQDN and its
// StreamID. A name has at most one live agent, one that is neither
// REVOKED nor RETIRED, and any number of ended ones, which the store keeps
// as they were. A lookup by name finds the current agent, the one with
// the latest CreatedAt, and of two with the same CreatedAt the one stored
// last: a name is registered again only once its agent ended, so that is
// the live one when there is one.
//
// An FQDN is compared exactly: the registry normalises a name before it
// reaches the store. A store never keeps or hands out a caller's *Agent:
// what goes in is copied and what comes out is a copy, so a caller can
// change a value it created or fetched without touching the store.
//
// Every method honours its context. A method called with a context that
// has already ended returns the context's error and changes nothing.
type Store interface {
	// CreateAgent adds a. It returns ErrAgentExists, and changes nothing,
	// if a is live and a live agent holds a.FQDN, or if the store holds
	// an agent at a.FQDN with a.StreamID.
	CreateAgent(ctx context.Context, a *Agent) error

	// DeleteAgent removes the agent at fqdn with streamID. It returns
	// ErrAgentNotFound, and changes nothing, if no agent is there.
	DeleteAgent(ctx context.Context, fqdn, streamID string) error

	// GetAgent returns the current agent at fqdn, or ErrAgentNotFound.
	GetAgent(ctx context.Context, fqdn string) (*Agent, error)

	// UpdateAgent replaces the agent at a.FQDN with a.StreamID with a,
	// every field except CreatedAt, which keeps the value CreateAgent
	// stored. It returns ErrAgentNotFound, and changes nothing, if no
	// agent is there.
	UpdateAgent(ctx context.Context, a *Agent) error

	// ListAgents returns the agents that match q, every registration of a
	// name included, ordered by q's sort key, then FQDN, then StreamID, all
	// in q's direction. The zero ListQuery returns every agent in FQDN
	// order.
	ListAgents(ctx context.Context, q ListQuery) ([]*Agent, error)

	// InTransaction runs fn against a Store whose writes land together or
	// not at all. The transaction commits when fn returns nil and rolls
	// back when fn returns an error, which InTransaction returns as it is,
	// or when ctx ends before the commit, which returns ctx.Err(). Inside
	// fn, reads see the transaction's own writes. A call to InTransaction
	// on tx joins the enclosing transaction: fn runs against the same tx,
	// and the outermost call decides the outcome.
	//
	// Transactions that touch one agent are serialised: of two that read
	// and then write the same agent, one runs to its end before the other
	// reads, so the other sees the first's writes and a read-check-write
	// of an agent inside one transaction decides on the agent as it is.
	// This is what makes a transition happen once: two attempts to
	// activate the same agent at the same moment produce one transition,
	// because the second finds the agent already past PROVISIONING. The
	// sqlite store has it from its single connection, which runs
	// transactions one after another; a store over several connections
	// must lock the agent's row for the transaction.
	InTransaction(ctx context.Context, fn func(tx Store) error) error
}

// ListSort is the key a ListQuery orders by.
type ListSort int

const (
	// ListByFQDN orders by name.
	ListByFQDN ListSort = iota
	// ListByCreatedAt orders by CreatedAt.
	ListByCreatedAt
	// ListByLastTransitionAt orders by LastTransitionAt.
	ListByLastTransitionAt
)

// ListQuery selects and orders the agents ListAgents returns. A zero
// field filters nothing; the filters combine with AND.
type ListQuery struct {
	Sort       ListSort
	Descending bool

	// From starts the list at the first agent whose FQDN is From or sorts
	// after it in the query's direction. It applies to ListByFQDN only.
	From string

	// After starts the list just past this position, exclusive.
	After *ListPosition

	// Limit caps the agents returned; zero or less means no cap.
	Limit int

	// States keeps the agents in any of these states.
	States []dnsidlog.AgentState

	// CreatedSince and TransitionedSince are inclusive, CreatedBefore and
	// TransitionedBefore exclusive.
	CreatedSince, CreatedBefore           time.Time
	TransitionedSince, TransitionedBefore time.Time

	// Zone keeps the agents registered under exactly this zone.
	Zone string

	// RevocationReason keeps the REVOKED agents with this reason.
	RevocationReason string
}

// ListPosition is where an agent sorts in a list: At is its sort key's
// time, unused under ListByFQDN.
type ListPosition struct {
	At       time.Time
	FQDN     string
	StreamID string
}

// Position is where a sorts under sort.
func (a *Agent) Position(sort ListSort) ListPosition {
	p := ListPosition{FQDN: a.FQDN, StreamID: a.StreamID}
	switch sort {
	case ListByCreatedAt:
		p.At = a.CreatedAt
	case ListByLastTransitionAt:
		p.At = a.LastTransitionAt
	}
	return p
}
