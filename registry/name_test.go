package registry

import (
	"errors"
	"strings"
	"testing"
)

func TestNormalizeFQDN(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    string
		wantErr bool
	}{
		{"plain", "agent.example.test", "agent.example.test", false},
		{"upper case is lowered", "Agent.Example.TEST", "agent.example.test", false},
		{"trailing dot is dropped", "agent.example.test.", "agent.example.test", false},
		{"surrounding space is dropped", "  agent.example.test ", "agent.example.test", false},
		{"digits and hyphens", "a-1.b2.example", "a-1.b2.example", false},
		{"single label", "localhost", "localhost", false},
		{"empty", "", "", true},
		{"only a dot", ".", "", true},
		{"two trailing dots", "a.example..", "", true},
		{"empty label", "a..example", "", true},
		{"leading hyphen", "-a.example", "", true},
		{"trailing hyphen", "a-.example", "", true},
		{"underscore", "_dnsid.example", "", true},
		{"space inside", "a b.example", "", true},
		{"unicode", "bücher.example", "", true},
		{"label of 63 is fine", strings.Repeat("a", 63) + ".example", strings.Repeat("a", 63) + ".example", false},
		{"label of 64 is too long", strings.Repeat("a", 64) + ".example", "", true},
		{"name of 255 is too long", strings.Repeat("a.", 127) + "a", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NormalizeFQDN(tt.in)
			if (err != nil) != tt.wantErr {
				t.Fatalf("NormalizeFQDN(%q) error = %v, wantErr %v", tt.in, err, tt.wantErr)
			}
			if err != nil && !errors.Is(err, ErrInvalidName) {
				t.Fatalf("error %v does not match ErrInvalidName", err)
			}
			if got != tt.want {
				t.Fatalf("NormalizeFQDN(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}
