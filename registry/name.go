package registry

import (
	"errors"
	"fmt"
	"strings"
)

// ErrInvalidName is matched by every refusal of a name: a label that is
// not letters, digits and hyphens, a name too long for DNS, or a name
// outside the managed zone.
var ErrInvalidName = errors.New("invalid name")

// maxFQDNLength is the longest presentation-form name DNS carries.
const maxFQDNLength = 253

// maxLabelLength is the longest single label DNS carries.
const maxLabelLength = 63

// NormalizeFQDN returns the name in the form the registry stores and
// compares: lower case, no trailing dot, every label letters, digits and
// hyphens with neither end a hyphen. It is the only name syntax this
// server accepts; internationalised names arrive already in their ASCII
// form, which is how dnsid-go sends them.
func NormalizeFQDN(name string) (string, error) {
	name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if name == "" {
		return "", fmt.Errorf("registry: %w: empty name", ErrInvalidName)
	}
	if len(name) > maxFQDNLength {
		return "", fmt.Errorf("registry: %w: %q is longer than %d characters", ErrInvalidName, name, maxFQDNLength)
	}
	for _, label := range strings.Split(name, ".") {
		if err := validLabel(label); err != nil {
			return "", fmt.Errorf("registry: %w: %q: %w", ErrInvalidName, name, err)
		}
	}
	return name, nil
}

// validLabel checks one DNS label: 1 to 63 characters of letters, digits
// and hyphens, not starting or ending with a hyphen.
func validLabel(label string) error {
	if label == "" {
		return errors.New("empty label")
	}
	if len(label) > maxLabelLength {
		return fmt.Errorf("label %q is longer than %d characters", label, maxLabelLength)
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return fmt.Errorf("label %q starts or ends with a hyphen", label)
	}
	for _, r := range label {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-':
		default:
			return fmt.Errorf("label %q has a character outside letters, digits and hyphens", label)
		}
	}
	return nil
}

// inZone reports whether name is strictly below zone.
func inZone(name, zone string) bool {
	return strings.HasSuffix(name, "."+zone)
}
