// Package dnsserver is the local nameserver over the memory DNSProvider:
// it answers queries from the records the registry published, on one
// address over UDP and TCP, for the developer environment and the local
// profile. It is the only package that imports the DNS library.
package dnsserver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/dnsid-ai/server/registry"
)

// DefaultTTL is the TTL of a record published without one. It is short
// because the local profile republishes on every transition and a
// developer wants to see the change at once.
const DefaultTTL = 60 * time.Second

// txtStringSize is the longest character-string a TXT record carries; a
// longer value is split and resolvers join the pieces.
const txtStringSize = 255

// listenAttempts is how often Listen retries when port 0 picks a UDP port
// that TCP cannot have.
const listenAttempts = 10

// Server answers DNS queries from a memory provider, authoritative for
// the zones it holds: the records at a name, NXDOMAIN for a name under a
// held zone with nothing at it, REFUSED for a name outside every zone.
type Server struct {
	provider *registry.MemoryDNSProvider
	udp, tcp *dns.Server
	addr     string

	closeOnce sync.Once
	closeErr  error
	done      chan struct{}
	serveErr  []error
	mu        sync.Mutex
}

// Listen starts a Server on addr over UDP and TCP. Port 0 picks a free
// port, which Addr reports.
func Listen(addr string, provider *registry.MemoryDNSProvider) (*Server, error) {
	if provider == nil {
		return nil, errors.New("dnsserver: a provider is required")
	}
	pc, ln, err := listenBoth(addr)
	if err != nil {
		return nil, fmt.Errorf("dnsserver: %w", err)
	}
	s := &Server{provider: provider, addr: ln.Addr().String(), done: make(chan struct{})}
	// Close must not run before the library has marked a server started,
	// or its shutdown is refused and the serve goroutine never returns.
	var started, stopped sync.WaitGroup
	started.Add(2)
	s.udp = &dns.Server{PacketConn: pc, Handler: s, NotifyStartedFunc: started.Done}
	s.tcp = &dns.Server{Listener: ln, Handler: s, NotifyStartedFunc: started.Done}
	for _, srv := range []*dns.Server{s.udp, s.tcp} {
		stopped.Add(1)
		go func() {
			defer stopped.Done()
			if err := srv.ActivateAndServe(); err != nil {
				s.mu.Lock()
				s.serveErr = append(s.serveErr, err)
				s.mu.Unlock()
			}
		}()
	}
	go func() {
		stopped.Wait()
		close(s.done)
	}()
	started.Wait()
	return s, nil
}

// listenBoth opens a UDP and a TCP socket on the same host and port.
func listenBoth(addr string) (net.PacketConn, net.Listener, error) {
	var (
		lc  net.ListenConfig
		ctx = context.Background()
		err error
	)
	for range listenAttempts {
		var pc net.PacketConn
		pc, err = lc.ListenPacket(ctx, "udp", addr)
		if err != nil {
			return nil, nil, err
		}
		var ln net.Listener
		ln, err = lc.Listen(ctx, "tcp", pc.LocalAddr().String())
		if err == nil {
			return pc, ln, nil
		}
		pc.Close()
		if _, port, _ := net.SplitHostPort(addr); port != "0" {
			break
		}
	}
	return nil, nil, err
}

// Addr is the address the server answers on, with the port it picked.
func (s *Server) Addr() string { return s.addr }

// Close stops both listeners and waits for them. A second call returns
// the first's result.
func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		s.closeErr = errors.Join(s.udp.ShutdownContext(ctx), s.tcp.ShutdownContext(ctx))
		<-s.done
		s.mu.Lock()
		s.closeErr = errors.Join(append([]error{s.closeErr}, s.serveErr...)...)
		s.mu.Unlock()
	})
	return s.closeErr
}

// ServeDNS implements dns.Handler.
func (s *Server) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(r)
	if opt := r.IsEdns0(); opt != nil {
		m.SetEdns0(dns.DefaultMsgSize, false)
	}
	if r.Opcode != dns.OpcodeQuery || len(r.Question) != 1 {
		m.Rcode = dns.RcodeRefused
		s.write(w, r, m)
		return
	}
	q := r.Question[0]
	if s.provider.ZoneOf(q.Name) == "" {
		m.Rcode = dns.RcodeRefused
		s.write(w, r, m)
		return
	}
	m.Authoritative = true
	records, exists := s.provider.Lookup(q.Name)
	if !exists {
		m.Rcode = dns.RcodeNameError
		s.write(w, r, m)
		return
	}
	for _, rec := range records {
		rtype := dns.StringToType[rec.Type]
		if q.Qtype != dns.TypeANY && rtype != q.Qtype && rtype != dns.TypeCNAME {
			continue
		}
		rr, err := resourceRecord(q.Name, rec)
		if err != nil {
			m.Rcode = dns.RcodeServerFailure
			m.Answer = nil
			break
		}
		m.Answer = append(m.Answer, rr)
	}
	s.write(w, r, m)
}

// write sends m, truncated to what the transport carries.
func (s *Server) write(w dns.ResponseWriter, r *dns.Msg, m *dns.Msg) {
	if w.RemoteAddr().Network() == "udp" {
		size := dns.MinMsgSize
		if opt := r.IsEdns0(); opt != nil {
			size = int(opt.UDPSize())
		}
		m.Truncate(size)
	}
	_ = w.WriteMsg(m)
}

// resourceRecord turns a provider record into the wire form, owned by the
// name as the question spelt it. A TXT value is split into
// character-strings; every other type is parsed from its presentation
// form, so a type this package never heard of still goes out.
func resourceRecord(owner string, rec registry.Record) (dns.RR, error) {
	ttl := rec.TTL
	if ttl == 0 {
		ttl = DefaultTTL
	}
	seconds := uint32(ttl / time.Second) //nolint:gosec // a TTL fits
	if rec.Type == "TXT" {
		return &dns.TXT{
			Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: seconds},
			Txt: splitTXT(rec.Value),
		}, nil
	}
	rr, err := dns.NewRR(fmt.Sprintf("%s %d IN %s %s", owner, seconds, rec.Type, rec.Value))
	if err != nil {
		return nil, fmt.Errorf("dnsserver: %s %s %q: %w", owner, rec.Type, rec.Value, err)
	}
	return rr, nil
}

// splitTXT cuts a value into character-strings of at most 255 bytes.
func splitTXT(value string) []string {
	var out []string
	for len(value) > txtStringSize {
		out = append(out, value[:txtStringSize])
		value = value[txtStringSize:]
	}
	return append(out, value)
}

// String lists the zones the server answers for, for the start-up log.
func (s *Server) String() string {
	return strings.Join(s.provider.Zones(), ", ")
}
