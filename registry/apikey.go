package registry

import "time"

// APIKey is one credential of the reference contract: a bearer key a
// program or an operator presents to call the API. The store keeps the
// hash of the key, never the key, which is shown once when it is created.
// The HTTP layer decides how the hash is computed and what the role means;
// the registry only keeps them.
type APIKey struct {
	// ID identifies the key in listings and when it is revoked. It is not
	// a secret.
	ID string
	// Name is what the creator called the key, for people. Not unique.
	Name string
	// Role is the authority the server grants the key, such as "admin" or
	// "member". Opaque here.
	Role string
	// Hash is the hash of the key as the server computes it. The store
	// finds a key by it when a request is authenticated.
	Hash []byte
	// CreatedAt is when the key was created.
	CreatedAt time.Time
}
