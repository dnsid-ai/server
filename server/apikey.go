package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/dnsid-ai/server/registry"
)

// API keys are the credentials of the reference contract: a random
// 256-bit value a client presents as a bearer token. The store keeps the
// SHA-256 of the key and nothing else. A plain hash is enough because the
// key is not a password: with 256 bits of entropy there is nothing for a
// dictionary or a rainbow table to guess, and a slow password hash would
// only add its cost to every request. The one key that may be weaker is
// the operator's --bootstrap-admin-key, which is why EnsureBootstrapKey
// refuses one shorter than MinAPIKeyLength.

// MinAPIKeyLength is the shortest key EnsureBootstrapKey accepts from an
// operator. A generated key is longer.
const MinAPIKeyLength = 16

// BootstrapKeyName is the name of the admin key the server starts with.
const BootstrapKeyName = "bootstrap"

// apiKeyBytes is the entropy of a generated key.
const apiKeyBytes = 32

// GenerateAPIKey returns a new key: 32 random bytes as unpadded base64url,
// the form a client puts after "Bearer ".
func GenerateAPIKey() (string, error) {
	var b [apiKeyBytes]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generating an API key: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// HashAPIKey returns the hash the store keeps for a key.
func HashAPIKey(key string) []byte {
	sum := sha256.Sum256([]byte(key))
	return sum[:]
}

// newAPIKeyID returns an identifier for a key: 8 random bytes as hex. It
// is shown in listings and used to revoke the key, so it is not a secret.
func newAPIKeyID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generating an API key ID: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// APIKeys is the Authenticator for API keys: the bearer token of the
// request is hashed and looked up in the store, and the principal is the
// key's ID with the key's role. A request with no bearer token, an unknown
// key or a revoked key yields no principal; nothing is cached, so revoking
// a key takes effect on the next request.
type APIKeys struct {
	Store registry.Store
}

// Authenticate implements Authenticator.
func (a APIKeys) Authenticate(r *http.Request) (*Principal, error) {
	key, ok := bearerToken(r)
	if !ok {
		return nil, nil
	}
	k, err := a.Store.APIKeyByHash(r.Context(), HashAPIKey(key))
	if errors.Is(err, registry.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("looking up the API key: %w", err)
	}
	return &Principal{Name: k.ID, Role: Role(k.Role)}, nil
}

// bearerToken returns the token of an "Authorization: Bearer <token>"
// header and false when the request carries none. The scheme is matched
// case-insensitively, as RFC 9110 says.
func bearerToken(r *http.Request) (string, bool) {
	scheme, token, found := strings.Cut(r.Header.Get("Authorization"), " ")
	if !found || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	token = strings.TrimSpace(token)
	return token, token != ""
}

// Chain is the Authenticator that tries each of its authenticators in
// order and returns the first principal. One that fails stops the chain
// with its error. cmd/dnsid-server puts API keys ahead of Anonymous when
// both are on.
type Chain []Authenticator

// Authenticate implements Authenticator.
func (c Chain) Authenticate(r *http.Request) (*Principal, error) {
	for _, a := range c {
		p, err := a.Authenticate(r)
		if err != nil {
			return nil, err
		}
		if p != nil {
			return p, nil
		}
	}
	return nil, nil
}

// EnsureBootstrapKey makes sure the store has an admin key to start from.
// With an operator key it stores that key as an admin unless it is already
// there, so a restart with the same flag changes nothing. With none it
// generates and stores a key when the store has no keys at all, and
// returns it so the composition root can print it once; a store that
// already has keys is left alone and nothing is returned.
func EnsureBootstrapKey(ctx context.Context, store registry.Store, operatorKey string) (generated string, err error) {
	if operatorKey != "" && len(operatorKey) < MinAPIKeyLength {
		return "", fmt.Errorf("the bootstrap admin key must be at least %d characters", MinAPIKeyLength)
	}
	err = store.InTransaction(ctx, func(tx registry.Tx) error {
		key := operatorKey
		if key != "" {
			_, err := tx.APIKeyByHash(ctx, HashAPIKey(key))
			if err == nil {
				return nil
			}
			if !errors.Is(err, registry.ErrNotFound) {
				return err
			}
		} else {
			existing, err := tx.ListAPIKeys(ctx)
			if err != nil {
				return err
			}
			if len(existing) > 0 {
				return nil
			}
			if key, err = GenerateAPIKey(); err != nil {
				return err
			}
			generated = key
		}
		id, err := newAPIKeyID()
		if err != nil {
			return err
		}
		return tx.CreateAPIKey(ctx, &registry.APIKey{
			ID:        id,
			Name:      BootstrapKeyName,
			Role:      string(RoleAdmin),
			Hash:      HashAPIKey(key),
			CreatedAt: time.Now().UTC(),
		})
	})
	if err != nil {
		return "", fmt.Errorf("bootstrap admin key: %w", err)
	}
	return generated, nil
}

// CreateAPIKey implements ServerInterface: POST /api/v1/api-keys. The key
// is generated here, stored hashed, and returned this once.
func (s *server) CreateAPIKey(w http.ResponseWriter, r *http.Request) {
	var req CreateAPIKeyJSONRequestBody
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, codeInvalidRequest, err.Error())
		return
	}
	role := Role(req.Role)
	if !role.Valid() {
		writeError(w, http.StatusBadRequest, codeInvalidRequest, "role must be "+string(RoleAdmin)+" or "+string(RoleMember))
		return
	}
	key, err := GenerateAPIKey()
	if err != nil {
		writeError(w, http.StatusInternalServerError, codeInternal, "generating the key failed")
		return
	}
	id, err := newAPIKeyID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, codeInternal, "generating the key failed")
		return
	}
	k := &registry.APIKey{ID: id, Name: req.Name, Role: string(role), Hash: HashAPIKey(key), CreatedAt: time.Now().UTC()}
	if err := s.deps.Store.CreateAPIKey(r.Context(), k); err != nil {
		writeError(w, http.StatusInternalServerError, codeInternal, "storing the key failed")
		return
	}
	writeJSON(w, http.StatusCreated, APIKeyCreated{ID: k.ID, Name: k.Name, Role: k.Role, CreatedAt: k.CreatedAt, Key: key})
}

// ListAPIKeys implements ServerInterface: GET /api/v1/api-keys. Oldest
// first, never the key itself.
func (s *server) ListAPIKeys(w http.ResponseWriter, r *http.Request) {
	keys, err := s.deps.Store.ListAPIKeys(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, codeInternal, "listing the keys failed")
		return
	}
	list := make([]APIKey, 0, len(keys))
	for _, k := range keys {
		list = append(list, APIKey{ID: k.ID, Name: k.Name, Role: k.Role, CreatedAt: k.CreatedAt})
	}
	writeJSON(w, http.StatusOK, APIKeyListResponse{APIKeys: list})
}

// RevokeAPIKey implements ServerInterface: DELETE /api/v1/api-keys/{id}.
// The key is deleted, so it stops authenticating on the next request and
// a second revoke is 404.
func (s *server) RevokeAPIKey(w http.ResponseWriter, r *http.Request, id APIKeyID) {
	err := s.deps.Store.DeleteAPIKey(r.Context(), id)
	switch {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, registry.ErrNotFound):
		writeError(w, http.StatusNotFound, codeAPIKeyNotFound, "no API key with id "+id)
	default:
		writeError(w, http.StatusInternalServerError, codeInternal, "revoking the key failed")
	}
}
