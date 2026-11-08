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
	return w.read(withAuthorization(ctx, "Bearer "+notTheToken(TargetFrom(ctx).Token)), path)
}

func (w *world) readWithAdminToken(ctx context.Context, path string) error {
	return w.read(withAuthorization(ctx, "Bearer "+TargetFrom(ctx).AdminToken), path)
}

// notTheToken is token with its last four characters changed: the
// registry's token with its last group replaced.
func notTheToken(token string) string {
	const n = 4
	if len(token) < n {
		return token + "-not"
	}
	suffix := "zzzz"
	if strings.HasSuffix(token, suffix) {
		suffix = "aaaa"
	}
	return token[:len(token)-n] + suffix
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
