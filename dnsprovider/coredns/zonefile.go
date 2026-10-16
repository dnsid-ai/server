package coredns

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// The SOA timers and the zone's default TTL. CoreDNS is the primary and
// the only server of this file, so refresh, retry and expire concern no
// secondary. minimum is the negative-caching TTL a resolver uses for a
// name that has no record yet, which is why it is short.
const (
	zoneTTL    = 3600
	soaRefresh = 7200
	soaRetry   = 3600
	soaExpire  = 1209600
	soaMinimum = 300
)

// The owner-name prefix of every record this provider manages.
const recordLabel = "_dnsid."

// maxTXTString is the longest string a TXT record carries; a longer
// record is split into several, which a resolver joins back.
const maxTXTString = 255

// renderZone is the file for the configuration, serial and records. The
// records are written in name order so the file is the same for the same
// state, with absolute owner names so a reader needs no origin.
func renderZone(cfg Config, serial uint32, records map[string]string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "; Managed by dnsid-server: rewritten whole on every change. Records at %s<agent> are the agents' _dnsid records.\n", recordLabel)
	fmt.Fprintf(&b, "$ORIGIN %s.\n$TTL %d\n", cfg.Zone, zoneTTL)
	fmt.Fprintf(&b, "%s. %d IN SOA %s. %s. %d %d %d %d %d\n", cfg.Zone, zoneTTL, cfg.Nameservers[0], cfg.Contact, serial, soaRefresh, soaRetry, soaExpire, soaMinimum)
	for _, ns := range cfg.Nameservers {
		fmt.Fprintf(&b, "%s. %d IN NS %s.\n", cfg.Zone, zoneTTL, ns)
	}
	ttl := int64(cfg.TTL.Seconds())
	for _, name := range slices.Sorted(maps.Keys(records)) {
		fmt.Fprintf(&b, "%s%s. %d IN TXT %s\n", recordLabel, name, ttl, txtRData(records[name]))
	}
	return []byte(b.String())
}

// txtRData is record as the quoted strings of a TXT record: split into
// strings of at most 255 bytes, with quotes and backslashes escaped and
// anything outside printable ASCII as \DDD.
func txtRData(record string) string {
	var b strings.Builder
	for i := 0; i < len(record) || i == 0; i += maxTXTString {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteByte('"')
		for _, c := range []byte(record[i:min(i+maxTXTString, len(record))]) {
			switch {
			case c == '"' || c == '\\':
				b.WriteByte('\\')
				b.WriteByte(c)
			case c < ' ' || c > '~':
				fmt.Fprintf(&b, "\\%03d", c)
			default:
				b.WriteByte(c)
			}
		}
		b.WriteByte('"')
	}
	return b.String()
}

// zone is what the reader recovers from a file: the SOA serial and the
// records at _dnsid names, keyed by the agent's canonical name.
type zone struct {
	serial  uint32
	records map[string]string
}

// parseZone reads a zone file for origin. It accepts the forms a person
// writes as well as what renderZone writes. Those are relative owner
// names, @, a blank owner that repeats the previous one, an optional TTL
// and class in either order, comments, parentheses across lines and
// escapes in strings. It refuses $ directives other than $ORIGIN for this
// zone and $TTL. It also refuses every record that is not the SOA, an NS
// at the apex or a TXT at a _dnsid name under the zone, since the next
// write drops it.
func parseZone(data []byte, origin string) (zone, error) {
	z := zone{records: make(map[string]string)}
	entries, err := tokenize(data)
	if err != nil {
		return z, err
	}
	var owner string
	sawSOA := false
	for _, e := range entries {
		if strings.HasPrefix(e.tokens[0].text, "$") {
			if err := checkDirective(e, origin); err != nil {
				return z, err
			}
			continue
		}
		toks := e.tokens
		if !e.indented {
			owner = absoluteName(toks[0].text, origin)
			toks = toks[1:]
		}
		if owner == "" {
			return z, fmt.Errorf("line %d: record without an owner name", e.line)
		}
		// TTL and class are optional and can come in either order.
		for len(toks) > 0 && (isTTL(toks[0]) || strings.EqualFold(toks[0].text, "IN")) {
			toks = toks[1:]
		}
		if len(toks) == 0 {
			return z, fmt.Errorf("line %d: record without a type", e.line)
		}
		rtype, rdata := strings.ToUpper(toks[0].text), toks[1:]
		switch {
		case rtype == "SOA" && owner == origin:
			if sawSOA {
				return z, fmt.Errorf("line %d: a second SOA", e.line)
			}
			if len(rdata) != 7 {
				return z, fmt.Errorf("line %d: SOA with %d fields, want 7", e.line, len(rdata))
			}
			serial, err := strconv.ParseUint(rdata[2].text, 10, 32)
			if err != nil {
				return z, fmt.Errorf("line %d: SOA serial %q: %w", e.line, rdata[2].text, err)
			}
			z.serial, sawSOA = uint32(serial), true
		case rtype == "NS" && owner == origin:
			// The nameservers come from the configuration.
		case rtype == "TXT" && strings.HasPrefix(owner, recordLabel) && underZone(owner[len(recordLabel):], origin):
			name := owner[len(recordLabel):]
			if _, ok := z.records[name]; ok {
				return z, fmt.Errorf("line %d: a second TXT record at %s; an agent has one record", e.line, owner)
			}
			var record strings.Builder
			for _, t := range rdata {
				if !t.quoted {
					return z, fmt.Errorf("line %d: TXT string %s is not quoted", e.line, t.text)
				}
				record.WriteString(t.text)
			}
			z.records[name] = record.String()
		default:
			return z, fmt.Errorf("line %d: %s record at %s is not one this server manages; the file holds only the SOA, the apex NS and %s<agent> TXT records", e.line, rtype, owner, recordLabel)
		}
	}
	if !sawSOA {
		return z, errors.New("no SOA record for " + origin)
	}
	return z, nil
}

// checkDirective accepts $ORIGIN naming this zone and $TTL, since the
// writer emits them, and refuses the rest: $INCLUDE and $GENERATE are
// lost on the next write, and another $ORIGIN changes what the relative
// names after it mean.
func checkDirective(e entry, origin string) error {
	switch strings.ToUpper(e.tokens[0].text) {
	case "$ORIGIN":
		if len(e.tokens) != 2 || absoluteName(e.tokens[1].text, origin) != origin {
			return fmt.Errorf("line %d: $ORIGIN is not the zone %s", e.line, origin)
		}
	case "$TTL":
		if len(e.tokens) != 2 || !isTTL(e.tokens[1]) {
			return fmt.Errorf("line %d: $TTL without a number", e.line)
		}
	default:
		return fmt.Errorf("line %d: %s is not a directive this server writes", e.line, e.tokens[0].text)
	}
	return nil
}

// absoluteName is the canonical form of an owner name as written in the
// file: @ is the origin, a trailing dot marks an absolute name, anything
// else is relative to the origin.
func absoluteName(name, origin string) string {
	switch {
	case name == "@":
		return origin
	case strings.HasSuffix(name, "."):
		return canonicalName(name)
	default:
		return canonicalName(name) + "." + origin
	}
}

func underZone(name, origin string) bool {
	return name == origin || strings.HasSuffix(name, "."+origin)
}

func isTTL(t token) bool {
	if t.quoted || t.text == "" {
		return false
	}
	for i := range len(t.text) {
		if t.text[i] < '0' || t.text[i] > '9' {
			return false
		}
	}
	return true
}

// A token is one field of a zone file entry; quoted says it was a quoted
// string, in which case text is its unescaped content.
type token struct {
	text   string
	quoted bool
}

// An entry is one logical record or directive: the tokens of one line, or
// of several joined by parentheses. indented says the line began with
// white space, so the owner name is the previous entry's.
type entry struct {
	line     int
	indented bool
	tokens   []token
}

// tokenize splits data into entries. A ; starts a comment to the end of
// the line, except inside a quoted string; parentheses join lines; a
// backslash escapes the next byte or three decimal digits, inside or
// outside quotes.
func tokenize(data []byte) ([]entry, error) {
	var (
		entries []entry
		cur     entry
		depth   int
		open    bool // cur has begun
	)
	flush := func() {
		if open && len(cur.tokens) > 0 {
			entries = append(entries, cur)
		}
		cur, open = entry{}, false
	}
	for n, line := range strings.Split(string(data), "\n") {
		if !open {
			cur = entry{line: n + 1, indented: len(line) > 0 && (line[0] == ' ' || line[0] == '\t')}
			open = true
		}
		toks, parens, err := tokenizeLine(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", n+1, err)
		}
		cur.tokens = append(cur.tokens, toks...)
		depth += parens
		if depth < 0 {
			return nil, fmt.Errorf("line %d: unbalanced parenthesis", n+1)
		}
		if depth == 0 {
			flush()
		}
	}
	if depth > 0 {
		return nil, errors.New("unclosed parenthesis at the end of the file")
	}
	return entries, nil
}

// tokenizeLine is the tokens of one line and the net count of parentheses
// opened on it.
func tokenizeLine(line string) ([]token, int, error) {
	var (
		toks   []token
		b      strings.Builder
		inTok  bool
		quoted bool
		parens int
	)
	end := func() {
		if inTok {
			toks = append(toks, token{text: b.String(), quoted: quoted})
		}
		b.Reset()
		inTok, quoted = false, false
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '\\':
			inTok = true
			if i+3 < len(line) && isDigits(line[i+1:i+4]) {
				v, _ := strconv.Atoi(line[i+1 : i+4])
				if v > 255 {
					return nil, 0, fmt.Errorf("escape \\%s is above 255", line[i+1:i+4])
				}
				b.WriteByte(byte(v))
				i += 3
				continue
			}
			if i+1 >= len(line) {
				return nil, 0, errors.New("backslash at the end of the line")
			}
			b.WriteByte(line[i+1])
			i++
		case quoted && c == '"':
			end()
		case quoted:
			b.WriteByte(c)
		case c == '"':
			end()
			inTok, quoted = true, true
		case c == ';':
			end()
			return toks, parens, nil
		case c == ' ' || c == '\t' || c == '\r':
			end()
		case c == '(':
			end()
			parens++
		case c == ')':
			end()
			parens--
		default:
			inTok = true
			b.WriteByte(c)
		}
	}
	if quoted {
		return nil, 0, errors.New("unterminated quoted string")
	}
	end()
	return toks, parens, nil
}

func isDigits(s string) bool {
	if len(s) != 3 {
		return false
	}
	for i := range 3 {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
