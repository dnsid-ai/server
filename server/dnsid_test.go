package server

import (
	"testing"

	dnsid "github.com/dnsid-ai/dnsid-go"
)

// The wire constants are this package's own so it builds without the SDK,
// but they must say exactly what dnsid-go's client checks for.
func TestWireConstantsMatchSDK(t *testing.T) {
	if publishProfile != dnsid.DefaultPublishProfile {
		t.Errorf("publishProfile = %q, dnsid-go DefaultPublishProfile = %q", publishProfile, dnsid.DefaultPublishProfile)
	}
	if statusReady != dnsid.RegistryStatusReady {
		t.Errorf("statusReady = %q, dnsid-go RegistryStatusReady = %q", statusReady, dnsid.RegistryStatusReady)
	}
}
