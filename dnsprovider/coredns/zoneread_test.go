package coredns_test

import (
	"os"
	"strconv"
	"strings"
	"testing"
)

// zoneFile is a zone file as the test's own reader sees it, independent of
// the package's parser so the two cannot agree by construction. It
// understands exactly what the provider writes: absolute owner names, a
// TTL, the IN class, a type and the rdata, with TXT rdata as quoted
// strings and the SOA on one line.
type zoneFile struct {
	serial uint32
	rrs    map[string][]rr // "<owner> <type>" -> records in file order
}

type rr struct {
	ttl     int
	rdata   string
	strings []string // TXT only, unescaped
}

func readZone(t *testing.T, path string) zoneFile {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading the zone file: %v", err)
	}
	z := zoneFile{rrs: make(map[string][]rr)}
	for n, line := range strings.Split(string(data), "\n") {
		if i := strings.IndexByte(line, ';'); i >= 0 && !strings.Contains(line[:i], `"`) {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "$") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 || fields[2] != "IN" || !strings.HasSuffix(fields[0], ".") {
			t.Fatalf("line %d: %q is not <owner.> <ttl> IN <type> <rdata>", n+1, line)
		}
		ttl, err := strconv.Atoi(fields[1])
		if err != nil {
			t.Fatalf("line %d: ttl %q: %v", n+1, fields[1], err)
		}
		rec := rr{ttl: ttl, rdata: strings.Join(fields[4:], " ")}
		switch fields[3] {
		case "SOA":
			serial, err := strconv.ParseUint(fields[6], 10, 32)
			if err != nil {
				t.Fatalf("line %d: serial %q: %v", n+1, fields[6], err)
			}
			z.serial = uint32(serial)
		case "TXT":
			rec.strings = txtStrings(t, n+1, strings.TrimSpace(line[strings.Index(line, "TXT")+3:]))
		}
		key := fields[0] + " " + fields[3]
		z.rrs[key] = append(z.rrs[key], rec)
	}
	return z
}

// txtStrings reads the quoted strings of a TXT rdata, unescaping \" and \\
// and \DDD.
func txtStrings(t *testing.T, line int, s string) []string {
	t.Helper()
	var out []string
	for s != "" {
		s = strings.TrimLeft(s, " \t")
		if s == "" {
			break
		}
		if s[0] != '"' {
			t.Fatalf("line %d: TXT rdata %q is not a quoted string", line, s)
		}
		var b strings.Builder
		i := 1
		for ; i < len(s) && s[i] != '"'; i++ {
			if s[i] != '\\' {
				b.WriteByte(s[i])
				continue
			}
			i++
			if i+2 < len(s) && s[i] >= '0' && s[i] <= '9' {
				v, err := strconv.Atoi(s[i : i+3])
				if err != nil {
					t.Fatalf("line %d: bad escape in %q", line, s)
				}
				b.WriteByte(byte(v))
				i += 2
				continue
			}
			b.WriteByte(s[i])
		}
		if i >= len(s) {
			t.Fatalf("line %d: unterminated string in %q", line, s)
		}
		out = append(out, b.String())
		s = s[i+1:]
	}
	return out
}
