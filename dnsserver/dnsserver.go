// Package dnsserver is the local nameserver of the DNSid server: it
// answers _dnsid TXT queries from the records the memory DNSProvider
// holds, so a resolver pointed at it sees what a registry would have
// published into a real zone. It exists for the local profile and the
// developer environment; a self-hosted server publishes through a real
// provider and runs no nameserver.
//
// The package isolates the DNS library. It imports registry for the
// memory provider's type and nothing else of this module.
package dnsserver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Records is what the nameserver answers from. registry.MemoryDNSProvider
// implements it; the server reads it on every query, so a change in the
// provider is visible to the next query.
type Records interface {
	// Record returns the TXT content published for the agent FQDN and
	// whether there is one.
	Record(fqdn string) (string, bool)
}

// Config is what Listen needs.
type Config struct {
	// Addr is the host:port to bind, for UDP and TCP both. Port 0 picks a
	// free port; Addr then reports it.
	Addr string
	// Records is where the answers come from.
	Records Records
	// Logger receives the server's structured log. Nil means slog.Default.
	Logger *slog.Logger
}

// Timeouts for one DNS exchange and for draining on Close.
const (
	exchangeTimeout = 5 * time.Second
	closeTimeout    = 5 * time.Second
)

// ttl is the time to live of every answer. It is short because the local
// profile republishes on every transition and a developer wants to see
// the change at once; nothing caches between the runner and this server.
const ttl = 60

// recordLabel is the label under the agent's name the record lives at.
const recordLabel = "_dnsid."

// maxTXTString is the longest character-string one TXT record element
// carries. A longer record is split; resolvers join the pieces.
const maxTXTString = 255

// Server is a running nameserver. Listen starts it; Close stops it.
type Server struct {
	records Records
	logger  *slog.Logger
	addr    string
	udp     *dns.Server
	tcp     *dns.Server
	// running holds the listeners that reported started, the only ones
	// Shutdown may be called on.
	running []*dns.Server

	// serveErr receives one result per listener goroutine.
	serveErr chan error
	once     sync.Once
	closeErr error
}

// Listen binds cfg.Addr for UDP and TCP, starts answering, and returns.
// ctx is used only while binding; the caller stops the server with Close.
func Listen(ctx context.Context, cfg Config) (*Server, error) {
	if cfg.Records == nil {
		return nil, errors.New("dnsserver: Config.Records is nil")
	}
	if cfg.Addr == "" {
		return nil, errors.New("dnsserver: Config.Addr is empty")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	pc, ln, err := bind(ctx, cfg.Addr)
	if err != nil {
		return nil, err
	}

	s := &Server{
		records:  cfg.Records,
		logger:   cfg.Logger,
		addr:     pc.LocalAddr().String(),
		serveErr: make(chan error, 2),
	}
	s.udp = &dns.Server{PacketConn: pc, Handler: s, ReadTimeout: exchangeTimeout, WriteTimeout: exchangeTimeout}
	s.tcp = &dns.Server{Listener: ln, Handler: s, ReadTimeout: exchangeTimeout, WriteTimeout: exchangeTimeout}

	// Wait until both listeners are serving, or one has failed to start,
	// before returning: the library's Shutdown refuses a server that has
	// not started yet, so a Close right after Listen must not race it.
	started := make(chan *dns.Server, 2)
	for _, srv := range []*dns.Server{s.udp, s.tcp} {
		srv.NotifyStartedFunc = func() { started <- srv }
		go func() { s.serveErr <- srv.ActivateAndServe() }()
	}
	failed := false
	for range 2 {
		select {
		case srv := <-started:
			s.running = append(s.running, srv)
		case err := <-s.serveErr:
			failed = true
			s.serveErr <- err // Close drains one result per listener
		}
	}
	if failed {
		return nil, fmt.Errorf("dnsserver: start on %s: %w", s.addr, s.Close())
	}
	return s, nil
}

// bind opens the UDP socket and the TCP listener on the same port. When
// addr asks for port 0 the kernel picks one for UDP and TCP follows it;
// if something else grabs that TCP port in between, bind tries again.
func bind(ctx context.Context, addr string) (net.PacketConn, net.Listener, error) {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, nil, fmt.Errorf("dnsserver: listen on %s: %w", addr, err)
	}
	var lc net.ListenConfig
	const attempts = 5
	for range attempts {
		pc, err := lc.ListenPacket(ctx, "udp", addr)
		if err != nil {
			return nil, nil, fmt.Errorf("dnsserver: listen udp on %s: %w", addr, err)
		}
		ln, err := lc.Listen(ctx, "tcp", pc.LocalAddr().String())
		if err == nil {
			return pc, ln, nil
		}
		pc.Close()
		if port != "0" {
			return nil, nil, fmt.Errorf("dnsserver: listen tcp on %s: %w", addr, err)
		}
	}
	return nil, nil, fmt.Errorf("dnsserver: listen on %s: no port free for both udp and tcp after %d attempts", addr, attempts)
}

// Addr is the host:port the server is bound to, the UDP and TCP port
// being the same.
func (s *Server) Addr() string { return s.addr }

// Close stops answering, waits for in-flight exchanges up to a short
// deadline, and returns the first error either listener reported while
// serving. It is safe to call more than once.
func (s *Server) Close() error {
	s.once.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), closeTimeout)
		defer cancel()
		var errs []error
		for _, srv := range s.running {
			if err := srv.ShutdownContext(ctx); err != nil {
				errs = append(errs, err)
			}
		}
		for range 2 {
			if err := <-s.serveErr; err != nil {
				errs = append(errs, err)
			}
		}
		s.closeErr = errors.Join(errs...)
	})
	return s.closeErr
}

// ServeDNS answers one query. Only _dnsid.<fqdn> names with a record
// exist: the record's TXT is the answer, another type at that name is an
// empty NOERROR, as is the agent's own name, and anything else is
// NXDOMAIN. There is no zone here, so no SOA accompanies a negative
// answer.
func (s *Server) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = true
	m.RecursionAvailable = false
	if len(r.Question) != 1 {
		m.Rcode = dns.RcodeFormatError
		s.write(w, m)
		return
	}

	q := r.Question[0]
	switch {
	case q.Qclass != dns.ClassINET && q.Qclass != dns.ClassANY:
		m.Rcode = dns.RcodeRefused
	case !s.nameExists(q.Name):
		m.Rcode = dns.RcodeNameError
	case q.Qtype == dns.TypeTXT || q.Qtype == dns.TypeANY:
		if record, ok := s.recordAt(q.Name); ok {
			m.Answer = []dns.RR{&dns.TXT{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: ttl},
				Txt: splitTXT(record),
			}}
		}
	}

	if opt := r.IsEdns0(); opt != nil {
		m.SetEdns0(dns.DefaultMsgSize, false)
	}
	if _, isTCP := w.RemoteAddr().(*net.TCPAddr); !isTCP {
		size := dns.MinMsgSize
		if opt := r.IsEdns0(); opt != nil && int(opt.UDPSize()) > size {
			size = int(opt.UDPSize())
		}
		m.Truncate(size)
	}
	s.write(w, m)
}

// recordAt returns the record whose TXT lives at the query name, which
// must be _dnsid.<fqdn> for an agent with a record.
func (s *Server) recordAt(qname string) (string, bool) {
	agent, ok := strings.CutPrefix(canonicalName(qname), recordLabel)
	if !ok {
		return "", false
	}
	return s.records.Record(agent)
}

// nameExists reports whether the query name is one this server holds data
// at or below: a record's _dnsid.<fqdn> name, or the <fqdn> above it.
func (s *Server) nameExists(qname string) bool {
	if _, ok := s.recordAt(qname); ok {
		return true
	}
	_, ok := s.records.Record(canonicalName(qname))
	return ok
}

func (s *Server) write(w dns.ResponseWriter, m *dns.Msg) {
	if err := w.WriteMsg(m); err != nil {
		s.logger.Debug("dnsserver: writing reply", "remote", w.RemoteAddr(), "err", err)
	}
}

// canonicalName lower-cases a query name and drops the trailing dot, which
// is the form registry keys records by.
func canonicalName(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

// splitTXT cuts record into the 255-byte character-strings one TXT record
// carries. An empty record is one empty string.
func splitTXT(record string) []string {
	if record == "" {
		return []string{""}
	}
	parts := make([]string, 0, len(record)/maxTXTString+1)
	for len(record) > maxTXTString {
		parts = append(parts, record[:maxTXTString])
		record = record[maxTXTString:]
	}
	return append(parts, record)
}
