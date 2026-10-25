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
// is its consumer. It holds agents by FQDN, the events of each, and
// groups writes into transactions. The sqlite package implements it, and storetest.Run is
// the contract any implementation must pass.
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
	// if the store already holds an agent at a.FQDN.
	CreateAgent(ctx context.Context, a *Agent) error

	// GetAgent returns the agent at fqdn, or ErrAgentNotFound.
	GetAgent(ctx context.Context, fqdn string) (*Agent, error)

	// UpdateAgent replaces the agent at a.FQDN with a, every field
	// except CreatedAt, which keeps the value CreateAgent stored. It
	// returns ErrAgentNotFound, and changes nothing, if no agent is
	// there.
	UpdateAgent(ctx context.Context, a *Agent) error

	// ListAgents returns every agent, ordered by FQDN.
	ListAgents(ctx context.Context) ([]*Agent, error)

	// AppendEvent adds e to the events of the agent at e.FQDN and sets
	// e.Sequence to the number it assigned, greater than every number
	// assigned before. It returns ErrAgentNotFound, and changes nothing,
	// if no agent is there.
	AppendEvent(ctx context.Context, e *Event) error

	// ListEvents returns the events of the agent at fqdn whose sequence
	// number is greater than after, oldest first, at most limit of them;
	// a limit of zero or less means all. It returns ErrAgentNotFound,
	// rather than an empty list, if no agent is there.
	ListEvents(ctx context.Context, fqdn string, after int64, limit int) ([]*Event, error)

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
