package conformance

import (
	"context"
	"fmt"
	"strings"

	"github.com/cucumber/godog"
)

// The auth-token feature's steps: the runner sends the token it was told,
// another token or none, and reads what the registry answers.

// toldToken is the Background of the auth-token feature: without --token
// the target may accept anyone, so there is nothing to check.
func (w *world) toldToken(ctx context.Context) error {
	if TargetFrom(ctx).Token == "" {
		return fmt.Errorf("%w: no --token names the registry's token", godog.ErrSkip)
	}
	return nil
}

func (w *world) toldAdminToken(ctx context.Context) error {
	if TargetFrom(ctx).AdminToken == "" {
		return fmt.Errorf("%w: no --admin-token names the registry's admin token", godog.ErrSkip)
	}
	return nil
}

func (w *world) readWithNoCredential(ctx context.Context, path string) error {
	return w.read(withAuthorization(ctx, ""), path)
}

func (w *world) readWithWrongToken(ctx context.Context, path string) error {
	target := TargetFrom(ctx)
	return w.read(withAuthorization(ctx, "Bearer "+notTheToken(target.Token, target.AdminToken)), path)
}

func (w *world) readWithAdminToken(ctx context.Context, path string) error {
	return w.read(withAuthorization(ctx, "Bearer "+TargetFrom(ctx).AdminToken), path)
}

// notTheToken is token with each of its last four characters replaced by
// one that matches neither token nor admin at that position.
func notTheToken(token, admin string) string {
	b := []byte(token)
	for i := max(len(b)-4, 0); i < len(b); i++ {
		for _, c := range []byte("abc") {
			if c != token[i] && (i >= len(admin) || c != admin[i]) {
				b[i] = c
				break
			}
		}
	}
	return string(b)
}

// asksForBearer checks that the last answer's WWW-Authenticate header
// names the Bearer scheme.
func (w *world) asksForBearer() error {
	got := w.header.Get("WWW-Authenticate")
	scheme, _, _ := strings.Cut(got, " ")
	if !strings.EqualFold(scheme, "Bearer") {
		return fmt.Errorf("%s returned WWW-Authenticate %q, want the Bearer scheme", w.what, got)
	}
	return nil
}
