package registry

import (
	"context"
	"errors"
)

// ErrNotFound is returned when no agent, or no published record, has the
// given FQDN.
var ErrNotFound = errors.New("not found")

// ErrAlreadyExists is returned when an agent with the FQDN is already
// stored, or a record for it is already published.
var ErrAlreadyExists = errors.New("already exists")

// Tx is the view of a Store that is available inside one transaction, and
// the data methods a Store offers outside one. Every method returns copies:
// changing a returned Agent, Challenge, Event or APIKey, or the one passed
// in, changes nothing stored until it is written back. A cancelled context
// is refused before anything is read or written.
type Tx interface {
	// CreateAgent stores a new agent. It returns ErrAlreadyExists when
	// one with the FQDN is already stored.
	CreateAgent(ctx context.Context, a *Agent) error
	// Agent returns the agent with the FQDN, or ErrNotFound.
	Agent(ctx context.Context, fqdn string) (*Agent, error)
	// UpdateAgent replaces the stored agent with the same FQDN. It returns
	// ErrNotFound when there is none.
	UpdateAgent(ctx context.Context, a *Agent) error
	// ListAgents returns agents ordered by FQDN, starting after the given
	// FQDN ("" means from the first) and at most limit of them (0 or less
	// means all). The FQDN of the last agent returned is the cursor for
	// the next page.
	ListAgents(ctx context.Context, after string, limit int) ([]*Agent, error)

	// PutChallenge stores the agent's outstanding challenge, replacing any
	// it already had. The store does not require the agent to exist.
	PutChallenge(ctx context.Context, c *Challenge) error
	// Challenge returns the agent's outstanding challenge, or ErrNotFound.
	Challenge(ctx context.Context, fqdn string) (*Challenge, error)
	// DeleteChallenge removes the agent's outstanding challenge. It returns
	// ErrNotFound when there is none, so consuming a challenge twice fails.
	DeleteChallenge(ctx context.Context, fqdn string) error

	// CreateAPIKey stores a new API key. It returns ErrAlreadyExists when
	// one with the ID, or one with the hash, is already stored.
	CreateAPIKey(ctx context.Context, k *APIKey) error
	// APIKeyByHash returns the API key with the hash, or ErrNotFound. It
	// is how a presented key is looked up.
	APIKeyByHash(ctx context.Context, hash []byte) (*APIKey, error)
	// ListAPIKeys returns every API key ordered by CreatedAt, then ID.
	ListAPIKeys(ctx context.Context) ([]*APIKey, error)
	// DeleteAPIKey removes the API key with the ID. It returns ErrNotFound
	// when there is none, so revoking a key twice fails.
	DeleteAPIKey(ctx context.Context, id string) error

	// AppendEvent stores the event and sets its Seq to the next in the
	// store's sequence, which is strictly increasing across every agent.
	// The store does not require the agent to exist.
	AppendEvent(ctx context.Context, e *Event) error
	// Events returns the agent's events newest first: those with Seq below
	// before (0 means from the newest), at most limit of them (0 or less
	// means all). An agent with no events, or no agent at all, gives an
	// empty list; the Seq of the last event returned is the cursor for
	// the next page.
	Events(ctx context.Context, fqdn string, before int64, limit int) ([]*Event, error)
}

// Store keeps agents, their challenges, their events and the API keys.
// Calls outside InTransaction are each atomic on their own; InTransaction
// makes a sequence of them atomic.
//
// A SQLite store runs fn inside one database transaction and commits when
// fn returns nil. The memory store serialises transactions under a mutex
// and restores its state when fn fails. Either way the Tx handed to fn is
// valid only until fn returns, and fn must not call back into the Store it
// came from.
type Store interface {
	Tx
	// InTransaction runs fn with a transaction-scoped view of the store.
	// Writes made through tx are visible to reads through tx at once, and
	// to everyone after fn returns nil. If fn returns an error none of
	// them are kept and the error is returned.
	InTransaction(ctx context.Context, fn func(tx Tx) error) error
}
