package server

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// generatedToken is the shape of a token OpenToken writes: 32 lowercase
// base32 characters in groups of four, and a newline.
var generatedToken = regexp.MustCompile(`^[a-z2-7]{4}(-[a-z2-7]{4}){7}\n$`)

// readTokenFiles returns the admin and user token files' contents.
func readTokenFiles(t *testing.T, dir string) (admin, user string) {
	t.Helper()
	a, err := os.ReadFile(filepath.Join(dir, AdminTokenFile))
	require.NoError(t, err)
	u, err := os.ReadFile(filepath.Join(dir, UserTokenFile))
	require.NoError(t, err)
	return string(a), string(u)
}

// authenticateWith runs tok on a request carrying authorization, or no
// Authorization header when it is empty.
func authenticateWith(t *testing.T, tok *Token, authorization string) *Principal {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/agent", nil)
	if authorization != "" {
		r.Header.Set("Authorization", authorization)
	}
	p, err := tok.Authenticate(r)
	require.NoError(t, err)
	return p
}

func TestOpenTokenGenerates(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	tok, err := OpenToken(dir)
	require.NoError(t, err)

	admin, user := readTokenFiles(t, dir)
	assert.Regexp(t, generatedToken, admin)
	assert.Regexp(t, generatedToken, user)
	assert.NotEqual(t, admin, user)
	for _, name := range []string{AdminTokenFile, UserTokenFile} {
		info, err := os.Stat(filepath.Join(dir, name))
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), name)
	}

	var logs bytes.Buffer
	tok.ApplyLogger(slog.New(slog.NewTextHandler(&logs, nil)))
	assert.Contains(t, logs.String(), filepath.Join(dir, AdminTokenFile))
	assert.Contains(t, logs.String(), filepath.Join(dir, UserTokenFile))
	assert.NotContains(t, logs.String(), strings.TrimSpace(admin))
	assert.NotContains(t, logs.String(), strings.TrimSpace(user))
}

func TestOpenTokenReusesFiles(t *testing.T) {
	dir := t.TempDir()
	_, err := OpenToken(dir)
	require.NoError(t, err)
	admin, user := readTokenFiles(t, dir)

	tok, err := OpenToken(dir)
	require.NoError(t, err)
	againAdmin, againUser := readTokenFiles(t, dir)
	assert.Equal(t, admin, againAdmin)
	assert.Equal(t, user, againUser)
	assert.Equal(t, &Principal{Name: "admin", Role: RoleAdmin}, authenticateWith(t, tok, "Bearer "+strings.TrimSpace(admin)))

	var logs bytes.Buffer
	tok.ApplyLogger(slog.New(slog.NewTextHandler(&logs, nil)))
	assert.Empty(t, logs.String(), "a start that generated nothing logs nothing")
}

func TestOpenTokenGeneratesOnlyTheMissingFile(t *testing.T) {
	dir := t.TempDir()
	_, err := OpenToken(dir)
	require.NoError(t, err)
	admin, _ := readTokenFiles(t, dir)
	require.NoError(t, os.Remove(filepath.Join(dir, UserTokenFile)))

	tok, err := OpenToken(dir)
	require.NoError(t, err)
	againAdmin, user := readTokenFiles(t, dir)
	assert.Equal(t, admin, againAdmin)
	assert.Regexp(t, generatedToken, user)
	assert.Equal(t, []string{filepath.Join(dir, UserTokenFile)}, tok.generated)
}

func TestOpenTokenTakesTheOperatorsToken(t *testing.T) {
	dir := t.TempDir()
	own := strings.Repeat("operator", 5)
	require.NoError(t, os.WriteFile(filepath.Join(dir, UserTokenFile), []byte("  "+own+"\n\n"), 0o600))

	tok, err := OpenToken(dir)
	require.NoError(t, err)
	assert.Equal(t, &Principal{Name: "user", Role: RoleUser}, authenticateWith(t, tok, "Bearer "+own))
	_, user := readTokenFiles(t, dir)
	assert.Equal(t, "  "+own+"\n\n", user, "the file is left as the operator wrote it")
}

func TestOpenTokenRefuses(t *testing.T) {
	long := strings.Repeat("a", minTokenLength)
	tests := []struct {
		name string
		// setup writes the files before OpenToken and returns the path
		// the error must name.
		setup func(t *testing.T, dir string) string
		want  string
	}{
		{"a mode that lets group read", func(t *testing.T, dir string) string {
			path := filepath.Join(dir, AdminTokenFile)
			require.NoError(t, os.WriteFile(path, []byte(long+"\n"), 0o600))
			require.NoError(t, os.Chmod(path, 0o640))
			return path
		}, "mode 0640"},
		{"a mode that lets other read", func(t *testing.T, dir string) string {
			path := filepath.Join(dir, UserTokenFile)
			require.NoError(t, os.WriteFile(path, []byte(long+"\n"), 0o600))
			require.NoError(t, os.Chmod(path, 0o604))
			return path
		}, "mode 0604"},
		{"a token shorter than 32 characters", func(t *testing.T, dir string) string {
			path := filepath.Join(dir, AdminTokenFile)
			require.NoError(t, os.WriteFile(path, []byte(" "+long[1:]+" \n"), 0o600))
			return path
		}, "31 characters"},
		{"an empty file", func(t *testing.T, dir string) string {
			path := filepath.Join(dir, UserTokenFile)
			require.NoError(t, os.WriteFile(path, nil, 0o600))
			return path
		}, "0 characters"},
		{"a file that cannot be read", func(t *testing.T, dir string) string {
			path := filepath.Join(dir, AdminTokenFile)
			require.NoError(t, os.Mkdir(path, 0o700))
			return path
		}, "directory"},
		{"two files with the same token", func(t *testing.T, dir string) string {
			require.NoError(t, os.WriteFile(filepath.Join(dir, AdminTokenFile), []byte(long+"\n"), 0o600))
			path := filepath.Join(dir, UserTokenFile)
			require.NoError(t, os.WriteFile(path, []byte(long), 0o600))
			return path
		}, "hold the same token"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := tt.setup(t, dir)
			before, _ := os.Stat(path)
			beforeRaw, _ := os.ReadFile(path)

			_, err := OpenToken(dir)
			require.Error(t, err)
			assert.Contains(t, err.Error(), path)
			assert.Contains(t, err.Error(), tt.want)

			after, err := os.Stat(path)
			require.NoError(t, err)
			assert.Equal(t, before.Mode(), after.Mode(), "the mode is never changed")
			afterRaw, _ := os.ReadFile(path)
			assert.Equal(t, beforeRaw, afterRaw, "the file is never replaced")
		})
	}
}

func TestTokenAuthenticate(t *testing.T) {
	dir := t.TempDir()
	tok, err := OpenToken(dir)
	require.NoError(t, err)
	admin, user := readTokenFiles(t, dir)
	admin, user = strings.TrimSpace(admin), strings.TrimSpace(user)
	adminPrincipal := &Principal{Name: "admin", Role: RoleAdmin}
	userPrincipal := &Principal{Name: "user", Role: RoleUser}

	tests := []struct {
		name          string
		authorization string
		want          *Principal
	}{
		{"the admin token", "Bearer " + admin, adminPrincipal},
		{"the user token", "Bearer " + user, userPrincipal},
		{"the scheme in lower case", "bearer " + user, userPrincipal},
		{"the scheme in upper case", "BEARER " + admin, adminPrincipal},
		{"no header", "", nil},
		{"another scheme", "Basic " + user, nil},
		{"the scheme alone", "Bearer", nil},
		{"the token without a scheme", user, nil},
		{"another token", "Bearer " + user[:len(user)-4] + "zzzz", nil},
		{"the token without its dashes", "Bearer " + strings.ReplaceAll(user, "-", ""), nil},
		{"the token's SHA-256 is not the token", "Bearer " + string(tok.tokens[0].sum[:]), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, authenticateWith(t, tok, tt.authorization))
		})
	}
}

// TestTokenPrincipalReachesHandler shows that each token reaches a handler
// as its own principal, which no route tells apart until the roles have
// one.
func TestTokenPrincipalReachesHandler(t *testing.T) {
	dir := t.TempDir()
	tok, err := OpenToken(dir)
	require.NoError(t, err)
	admin, user := readTokenFiles(t, dir)

	var seen Principal
	extra := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen, _ = PrincipalFrom(r.Context())
		w.WriteHeader(http.StatusNoContent)
	})
	h := New(Deps{Authenticator: tok}, WithHandler("GET /api/v1/extra", extra))
	for token, want := range map[string]Principal{
		strings.TrimSpace(admin): {Name: "admin", Role: RoleAdmin},
		strings.TrimSpace(user):  {Name: "user", Role: RoleUser},
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/extra", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp := serve(t, h, req)
		resp.Body.Close()
		require.Equal(t, http.StatusNoContent, resp.StatusCode)
		assert.Equal(t, want, seen)
	}

	resp := serve(t, h, httptest.NewRequest(http.MethodGet, "/api/v1/extra", nil))
	resp.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	assert.Equal(t, "Bearer", resp.Header.Get("WWW-Authenticate"))
}
