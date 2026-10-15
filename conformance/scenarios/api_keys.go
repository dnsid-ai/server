package scenarios

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/dnsid-ai/server/conformance"
)

// Roles as the reference API names them.
const (
	roleAdmin  = "admin"
	roleMember = "member"
)

// apiKeyCreated is the scenarios' view of a created key: the key itself,
// shown once, beside what every listing shows.
type apiKeyCreated struct {
	apiKeySummary
	Key string `json:"key"`
}

// apiKeySummary is one key as a listing shows it, which must not include
// the key.
type apiKeySummary struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Role string `json:"role"`
	Key  string `json:"key"`
}

// requireAPIKey is the first step of every auth scenario: without an
// admin key the runner cannot say whether the target is right or wrong.
func requireAPIKey(t *conformance.Target) error {
	if t.APIKey == "" {
		return conformance.Preconditionf(conformance.CodeMissingAPIKey, "the auth suite needs --api-key with an admin key")
	}
	return nil
}

// apiKeyPath is the route of one key.
func apiKeyPath(id string) string {
	return "/api/v1/api-keys/" + url.PathEscape(id)
}

// createAPIKey asks the registry for a key with the role and checks the
// answer has what a client needs: an ID to revoke it by and the key.
func createAPIKey(ctx context.Context, t *conformance.Target, name, role string) (*apiKeyCreated, error) {
	var created apiKeyCreated
	status, err := requestJSON(ctx, t, http.MethodPost, "/api/v1/api-keys", map[string]string{"name": name, "role": role}, &created)
	if err != nil {
		return nil, fmt.Errorf("POST /api/v1/api-keys: %w", err)
	}
	switch {
	case status != http.StatusCreated:
		return nil, fmt.Errorf("POST /api/v1/api-keys returned %d, want 201", status)
	case created.ID == "":
		return nil, fmt.Errorf("POST /api/v1/api-keys returned no id")
	case created.Key == "":
		return nil, fmt.Errorf("POST /api/v1/api-keys returned no key: the key is shown once, here")
	case created.Role != role:
		return nil, fmt.Errorf("POST /api/v1/api-keys returned role %q, want %q", created.Role, role)
	}
	return &created, nil
}

// revokeAPIKey deletes the key and returns the registry's verdict.
func revokeAPIKey(ctx context.Context, t *conformance.Target, id string) (int, error) {
	return requestJSON(ctx, t, http.MethodDelete, apiKeyPath(id), nil, nil)
}

// apiKeys exercises key management and the two roles. An admin creates a
// member key and the listing shows it without the key itself. The member
// can reach an agent route but not an admin one, and after the key is
// revoked it is refused. Around that it checks that no key at all is
// refused.
func apiKeys() *conformance.Scenario {
	var member *apiKeyCreated
	const probe = "/api/v1/agent/nobody.unknown.invalid/status"
	return &conformance.Scenario{
		ID:    "api-keys",
		Suite: conformance.SuiteAuth,
		Tags:  []string{conformance.TagRequired, "security"},
		Steps: []conformance.Step{
			{
				Name: "create-member-key",
				Run: func(ctx context.Context, t *conformance.Target) error {
					if err := requireAPIKey(t); err != nil {
						return err
					}
					var err error
					member, err = createAPIKey(ctx, t, "conformance-member", roleMember)
					return err
				},
			},
			{
				Name: "list-keys",
				Run: func(ctx context.Context, t *conformance.Target) error {
					var list struct {
						APIKeys []apiKeySummary `json:"api_keys"`
					}
					if _, err := requestJSON(ctx, t, http.MethodGet, "/api/v1/api-keys", nil, &list); err != nil {
						return fmt.Errorf("GET /api/v1/api-keys: %w", err)
					}
					for _, k := range list.APIKeys {
						if k.Key != "" {
							return fmt.Errorf("GET /api/v1/api-keys lists key %s with its secret: a key is shown only when created", k.ID)
						}
						if k.ID == member.ID {
							if k.Role != roleMember {
								return fmt.Errorf("GET /api/v1/api-keys lists %s with role %q, want %q", k.ID, k.Role, roleMember)
							}
							return nil
						}
					}
					return fmt.Errorf("GET /api/v1/api-keys does not list the key %s just created", member.ID)
				},
			},
			{
				Name: "member-reaches-agent-route",
				Run: func(ctx context.Context, t *conformance.Target) error {
					_, err := requestJSON(ctx, t.WithAPIKey(member.Key), http.MethodGet, probe, nil, nil)
					return expectAPIError(err, "GET "+probe+" as a member", http.StatusNotFound, "")
				},
			},
			{
				Name: "member-forbidden-on-admin-route",
				Run: func(ctx context.Context, t *conformance.Target) error {
					as := t.WithAPIKey(member.Key)
					_, err := requestJSON(ctx, as, http.MethodPost, "/api/v1/api-keys", map[string]string{"name": "escalation", "role": roleAdmin}, nil)
					if err := expectAPIError(err, "POST /api/v1/api-keys as a member", http.StatusForbidden, ""); err != nil {
						return err
					}
					_, err = requestJSON(ctx, as, http.MethodGet, "/api/v1/api-keys", nil, nil)
					return expectAPIError(err, "GET /api/v1/api-keys as a member", http.StatusForbidden, "")
				},
			},
			{
				Name: "revoke-key",
				Run: func(ctx context.Context, t *conformance.Target) error {
					status, err := revokeAPIKey(ctx, t, member.ID)
					if err != nil {
						return fmt.Errorf("DELETE %s: %w", apiKeyPath(member.ID), err)
					}
					if status != http.StatusNoContent {
						return fmt.Errorf("DELETE %s returned %d, want 204", apiKeyPath(member.ID), status)
					}
					return nil
				},
			},
			{
				Name: "revoked-key-refused",
				Run: func(ctx context.Context, t *conformance.Target) error {
					_, err := requestJSON(ctx, t.WithAPIKey(member.Key), http.MethodGet, probe, nil, nil)
					return expectAPIError(err, "GET "+probe+" with a revoked key", http.StatusUnauthorized, "")
				},
			},
			{
				Name: "revoke-unknown-key",
				Run: func(ctx context.Context, t *conformance.Target) error {
					_, err := revokeAPIKey(ctx, t, member.ID)
					return expectAPIError(err, "DELETE "+apiKeyPath(member.ID)+" again", http.StatusNotFound, "")
				},
			},
			{
				Name: "no-key-refused",
				Run: func(ctx context.Context, t *conformance.Target) error {
					_, err := requestJSON(ctx, t.WithAPIKey(""), http.MethodGet, "/api/v1/api-keys", nil, nil)
					return expectAPIError(err, "GET /api/v1/api-keys with no credentials", http.StatusUnauthorized, "")
				},
			},
		},
		// The member key is revoked by the steps; this only matters when
		// one failed before revoke-key.
		Cleanup: func(ctx context.Context, t *conformance.Target) error {
			if member == nil {
				return nil
			}
			_, err := revokeAPIKey(ctx, t, member.ID)
			var apiErr *apiError
			if errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound {
				return nil
			}
			return err
		},
	}
}
