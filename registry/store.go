package registry

import (
	"context"
	"errors"
)

// ErrAgentExists reports a CreateAgent for an FQDN the store already holds.
var ErrAgentExists = errors.New("registry: agent exists")

// ErrAgentNotFound reports a GetAgent or UpdateAgent for an FQDN the store
// does not hold.
var ErrAgentNotFound = errors.New("registry: agent not found")

// Store is the registry's persistence, defined here because the registry
// is its consumer. It holds agents by FQDN and groups writes into
// transactions. The memory store is the default; the SQLite store is the
// other implementation planned, and storetest.Run is the contract both
// must pass.
//
// An FQDN is compared exactly: the registry normalises a name before it
// reaches the store. A store never keeps or hands out a caller's *Agent:
// what goes in is copied and what comes out is a copy, so a caller may
// change an agent it created or fetched without touching the store.
//
// Every method honours its context. A method called with a context that
// has already ended returns the context's error and changes nothing.
type Store interface {
	// CreateAgent adds a. It returns ErrAgentExists, and changes nothing,
	// if the store already holds an agent at a.FQDN.
	CreateAgent(ctx context.Context, a *Agent) error

	// GetAgent returns the agent at fqdn, or ErrAgentNotFound.
	GetAgent(ctx context.Context, fqdn string) (*Agent, error)

	// UpdateAgent replaces the agent at a.FQDN with a. It returns
	// ErrAgentNotFound, and changes nothing, if no agent is there.
	UpdateAgent(ctx context.Context, a *Agent) error

	// ListAgents returns every agent, ordered by FQDN.
	ListAgents(ctx context.Context) ([]*Agent, error)

	// InTransaction runs fn against a Store whose writes land together or
	// not at all. The transaction commits when fn returns nil and rolls
	// back when fn returns an error, which InTransaction returns as it is,
	// or when ctx ends before the commit, which returns ctx.Err(). Inside
	// fn, reads see the transaction's own writes. A call to InTransaction
	// on tx joins the enclosing transaction: fn runs against the same tx,
	// and the outermost call decides the outcome.
	InTransaction(ctx context.Context, fn func(tx Store) error) error
}
