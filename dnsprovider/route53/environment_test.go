package route53_test

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/route53"

	r53 "github.com/dnsid-ai/server/dnsprovider/route53"
)

// TestNewFromEnvironment builds a provider from the default AWS
// configuration under a hermetic environment: static placeholder
// credentials, a
// region, no shared files and the instance metadata service disabled, so
// nothing is read from the machine and nothing reaches the network.
func TestNewFromEnvironment(t *testing.T) {
	none := filepath.Join(t.TempDir(), "none")
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "example")
	t.Setenv("AWS_SESSION_TOKEN", "")
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_CONFIG_FILE", none)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", none)
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")

	t.Run("no hosted zone is refused", func(t *testing.T) {
		if _, err := r53.NewFromEnvironment(t.Context(), ""); err == nil {
			t.Fatal("NewFromEnvironment succeeded without a hosted zone")
		}
	})

	t.Run("builds a client", func(t *testing.T) {
		p, err := r53.NewFromEnvironment(t.Context(), zoneID, r53.WithTTL(5*time.Minute))
		if err != nil {
			t.Fatalf("NewFromEnvironment: %v", err)
		}
		if _, ok := p.Client.(*route53.Client); !ok {
			t.Fatalf("Client is %T, want *route53.Client", p.Client)
		}
		if p.HostedZoneID != zoneID {
			t.Fatalf("HostedZoneID = %q, want %q", p.HostedZoneID, zoneID)
		}
		if p.TTL != 5*time.Minute {
			t.Fatalf("TTL = %v, want the option's 5m", p.TTL)
		}
	})
}
