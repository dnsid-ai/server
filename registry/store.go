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
// is its consumer. It holds agents and their challenges by FQDN and groups
// writes into transactions. The sqlite package implements it, and
// storetest.Run is the contract any implementation must pass.
//
// An FQDN is compared exactly: the registry normalises a name before it
// reaches the store. A store never keeps or hands out a caller's *Agent or
// *Challenge: what goes in is copied and what comes out is a copy, so a
// caller can change a value it created or fetched without touching the
// store.
//
// Every method honours its context. A method called with a context that
// has already ended returns the context's error and changes nothing.
type Store interface {
	// CreateAgent adds a. It returns ErrAgentExists, and changes nothing,
	// if the store already holds an agent at a.FQDN.
	CreateAgent(ctx context.Context, a *Agent) error

	// GetAgent returns the agent at fqdn, or ErrAgentNotFound.
	GetAgent(ctx context.Context, fqdn string) (*Agent, error)

	// UpdateAgent replaces the agent at a.FQDN with a, except CreatedAt,
	// which keeps the value CreateAgent stored. It returns
	// ErrAgentNotFound, and changes nothing, if no agent is there.
	UpdateAgent(ctx context.Context, a *Agent) error

	// ListAgents returns every agent, ordered by FQDN.
	ListAgents(ctx context.Context) ([]*Agent, error)

	// CreateChallenge adds c as the outstanding challenge of the agent at
	// c.FQDN. It returns ErrChallengeExists, and changes nothing, if that
	// agent already has one. The store does not check that the agent
	// exists; the registry issues a challenge in the transaction that
	// creates the agent.
	CreateChallenge(ctx context.Context, c *Challenge) error

	// GetChallenge returns the outstanding challenge of the agent at fqdn,
	// or ErrChallengeNotFound.
	GetChallenge(ctx context.Context, fqdn string) (*Challenge, error)

	// ConsumeChallenge removes the outstanding challenge of the agent at
	// fqdn if its nonce is nonce, so that a nonce is answered at most once:
	// of two callers presenting the same nonce, exactly one succeeds and
	// the other gets ErrChallengeNotFound, which is also the answer when
	// the agent has no challenge or the nonce is another one.
	ConsumeChallenge(ctx context.Context, fqdn, nonce string) error

	// InTransaction runs fn against a Store whose writes land together or
	// not at all. The transaction commits when fn returns nil and rolls
	// back when fn returns an error, which InTransaction returns as it is,
	// or when ctx ends before the commit, which returns ctx.Err(). Inside
	// fn, reads see the transaction's own writes. A call to InTransaction
	// on tx joins the enclosing transaction: fn runs against the same tx,
	// and the outermost call decides the outcome.
	InTransaction(ctx context.Context, fn func(tx Store) error) error
}
