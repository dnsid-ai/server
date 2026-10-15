package route53

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/route53"
)

// Option adjusts a Provider built by NewFromEnvironment.
type Option func(*Provider)

// WithTTL sets the TTL of published records; zero means DefaultTTL.
func WithTTL(ttl time.Duration) Option {
	return func(p *Provider) { p.TTL = ttl }
}

// NewFromEnvironment returns a Provider for the hosted zone whose client is
// built from the default AWS configuration: the usual environment
// variables, shared config and credential files, and the instance or
// container role. Credentials are resolved on the first request, not
// here, so a missing credential surfaces as an error from PublishRecord
// rather than from this call. It is the one place a program that does not
// want to import the AWS SDK itself can get a working provider.
func NewFromEnvironment(ctx context.Context, hostedZoneID string, opts ...Option) (*Provider, error) {
	if hostedZoneID == "" {
		return nil, errors.New("route53: no hosted zone configured")
	}
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("route53: loading AWS configuration: %w", err)
	}
	p := &Provider{Client: route53.NewFromConfig(cfg), HostedZoneID: hostedZoneID}
	for _, opt := range opts {
		opt(p)
	}
	return p, nil
}
