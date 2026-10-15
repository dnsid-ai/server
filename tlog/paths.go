package tlog

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/transparency-dev/tessera/api/layout"
)

// OriginFromLogPrefix derives the checkpoint origin from a log prefix URL
// the way DNSid verifiers do: the host, with its port if one is given,
// followed by the path. "https://registry.test" gives "registry.test" and
// "https://log.example/log" gives "log.example/log". The prefix must be an
// absolute http or https URL with no userinfo, query, fragment or trailing
// slash, since that is the form a verifier accepts in an lr reference.
func OriginFromLogPrefix(prefix string) (string, error) {
	u, err := url.Parse(prefix)
	if err != nil {
		return "", fmt.Errorf("tlog: log prefix %q: %w", prefix, err)
	}
	switch {
	case u.Scheme != "http" && u.Scheme != "https":
		return "", fmt.Errorf("tlog: log prefix %q must use http or https", prefix)
	case u.Host == "":
		return "", fmt.Errorf("tlog: log prefix %q has no host", prefix)
	case u.User != nil:
		return "", fmt.Errorf("tlog: log prefix %q must not contain userinfo", prefix)
	case u.RawQuery != "" || u.Fragment != "" || u.ForceQuery:
		return "", fmt.Errorf("tlog: log prefix %q must not contain a query or fragment", prefix)
	}
	path := u.EscapedPath()
	if path == "/" {
		path = ""
	}
	if strings.HasSuffix(path, "/") {
		return "", fmt.Errorf("tlog: log prefix %q must not end with a slash", prefix)
	}
	return u.Host + path, nil
}

// ParseTileLevel parses the {L} segment of a "tile/{L}/{N}" path: a decimal
// level from 0 to 63.
func ParseTileLevel(s string) (uint64, error) {
	level, err := layout.ParseTileLevel(s)
	if err != nil {
		return 0, errors.New("tlog: invalid tile level")
	}
	return level, nil
}

// ParseTileIndex parses the {N} part of a "tile/{L}/{N}" or
// "tile/entries/{N}" path as C2SP tlog-tiles encodes it: groups of three
// digits, every group but the last prefixed with "x" and joined by "/", with
// an optional ".p/{W}" suffix for a partial tile. "x001/x234/067.p/8" is
// index 1234067 and width 8; a full tile has width 0.
func ParseTileIndex(s string) (index uint64, width uint8, err error) {
	index, width, err = layout.ParseTileIndexPartial(s)
	if err != nil {
		return 0, 0, errors.New("tlog: invalid tile index")
	}
	return index, width, nil
}
