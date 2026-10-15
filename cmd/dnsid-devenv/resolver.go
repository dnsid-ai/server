package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// resolver is the nameserver env hands to the SDKs and the runner. It
// answers for the environment's own names, forwards _dnsid queries under
// the zone to dnsid-server's nameserver, which holds the records, and
// forwards everything else to the system's nameservers, so a process can
// use it as its only resolver.
//
// For the base host, the zone, the entity and every name below the zone
// it answers A with the front's address, so an https URL on an agent's
// name reaches the front; AAAA and other types at those names are empty
// NOERROR answers, since the front listens on IPv4.
type resolver struct {
	zone     string
	names    map[string]bool // base host, zone, entity
	ip       net.IP          // the front's IPv4 address
	records  string          // dnsid-server's nameserver, host:port
	upstream []string        // the system's nameservers, host:port; may be empty
	timeout  time.Duration
}

// recordLabel is the label under an agent's name its record lives at.
const recordLabel = "_dnsid."

// resolverTTL is the time to live of the answers the resolver makes
// itself. Forwarded answers keep their own.
const resolverTTL = 60

// newResolver builds the resolver for the configuration, with the
// system's nameservers from resolv.conf as the upstream when it can be
// read.
func newResolver(c config) *resolver {
	r := &resolver{
		zone:    c.Zone,
		names:   map[string]bool{c.BaseHost: true, c.Zone: true, c.Entity: true},
		ip:      c.frontIP(),
		records: c.ServerDNSListen,
		timeout: 5 * time.Second,
	}
	if conf, err := dns.ClientConfigFromFile("/etc/resolv.conf"); err == nil {
		for _, server := range conf.Servers {
			r.upstream = append(r.upstream, net.JoinHostPort(server, conf.Port))
		}
	}
	return r
}

// ServeDNS implements dns.Handler.
func (r *resolver) ServeDNS(w dns.ResponseWriter, req *dns.Msg) {
	if len(req.Question) != 1 {
		r.reply(w, req, dns.RcodeFormatError)
		return
	}
	q := req.Question[0]
	name := strings.TrimSuffix(strings.ToLower(q.Name), ".")
	ctx, cancel := context.WithTimeout(context.Background(), r.timeout)
	defer cancel()
	switch {
	case q.Qclass != dns.ClassINET && q.Qclass != dns.ClassANY:
		r.reply(w, req, dns.RcodeRefused)
	case r.isRecord(name):
		r.forward(ctx, w, req, []string{r.records})
	case r.isOurs(name):
		r.answer(w, req, q)
	case len(r.upstream) > 0:
		r.forward(ctx, w, req, r.upstream)
	default:
		r.reply(w, req, dns.RcodeRefused)
	}
}

// isRecord reports whether the name is a _dnsid record name under the
// zone, which the server's nameserver answers.
func (r *resolver) isRecord(name string) bool {
	agent, ok := strings.CutPrefix(name, recordLabel)
	return ok && r.inZone(agent)
}

// isOurs reports whether the name is one the front serves.
func (r *resolver) isOurs(name string) bool {
	return r.names[name] || r.inZone(name)
}

func (r *resolver) inZone(name string) bool {
	return name == r.zone || strings.HasSuffix(name, "."+r.zone)
}

// answer is the authoritative answer for one of the front's names: an A
// record with the front's address, or nothing of that type.
func (r *resolver) answer(w dns.ResponseWriter, req *dns.Msg, q dns.Question) {
	m := new(dns.Msg)
	m.SetReply(req)
	m.Authoritative = true
	if q.Qtype == dns.TypeA || q.Qtype == dns.TypeANY {
		m.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: resolverTTL},
			A:   r.ip,
		}}
	}
	if opt := req.IsEdns0(); opt != nil {
		m.SetEdns0(dns.DefaultMsgSize, false)
	}
	r.write(w, m)
}

// forward sends the query on to the servers in turn over the transport it
// arrived on and relays the first answer; when none answers it is
// SERVFAIL.
func (r *resolver) forward(ctx context.Context, w dns.ResponseWriter, req *dns.Msg, servers []string) {
	client := &dns.Client{Net: "udp", Timeout: r.timeout}
	if _, isTCP := w.RemoteAddr().(*net.TCPAddr); isTCP {
		client.Net = "tcp"
	}
	var lastErr error
	for _, server := range servers {
		resp, _, err := client.ExchangeContext(ctx, req, server)
		if err == nil {
			resp.Id = req.Id
			r.write(w, resp)
			return
		}
		lastErr = err
	}
	log.Printf("resolver: forwarding %s to %v: %v", req.Question[0].Name, servers, lastErr)
	r.reply(w, req, dns.RcodeServerFailure)
}

func (r *resolver) reply(w dns.ResponseWriter, req *dns.Msg, rcode int) {
	m := new(dns.Msg)
	m.SetRcode(req, rcode)
	r.write(w, m)
}

func (r *resolver) write(w dns.ResponseWriter, m *dns.Msg) {
	if err := w.WriteMsg(m); err != nil {
		log.Printf("resolver: writing a reply to %s: %v", w.RemoteAddr(), err)
	}
}

// listenDNS binds addr for UDP and TCP and serves handler on both until
// Close. It mirrors dnsserver.Listen, which this command does not use
// because its records are not a provider's.
type dnsListener struct {
	addr    string
	servers []*dns.Server
	errs    chan error
	once    sync.Once
}

func listenDNS(ctx context.Context, addr string, handler dns.Handler) (*dnsListener, error) {
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(ctx, "udp", addr)
	if err != nil {
		return nil, fmt.Errorf("resolver: listen udp on %s: %w", addr, err)
	}
	ln, err := lc.Listen(ctx, "tcp", pc.LocalAddr().String())
	if err != nil {
		pc.Close()
		return nil, fmt.Errorf("resolver: listen tcp on %s: %w", pc.LocalAddr(), err)
	}
	l := &dnsListener{addr: pc.LocalAddr().String(), errs: make(chan error, 2)}
	udp := &dns.Server{PacketConn: pc, Handler: handler, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second}
	tcp := &dns.Server{Listener: ln, Handler: handler, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second}
	started := make(chan struct{}, 2)
	for _, srv := range []*dns.Server{udp, tcp} {
		srv.NotifyStartedFunc = func() { started <- struct{}{} }
		go func() { l.errs <- srv.ActivateAndServe() }()
	}
	for range 2 {
		select {
		case <-started:
		case err := <-l.errs:
			l.errs <- err
			return nil, errors.Join(fmt.Errorf("resolver: start on %s", l.addr), l.Close())
		}
	}
	l.servers = []*dns.Server{udp, tcp}
	return l, nil
}

// Addr is the host:port the listener is bound to.
func (l *dnsListener) Addr() string { return l.addr }

// Close stops both servers and returns the first serving error.
func (l *dnsListener) Close() error {
	var err error
	l.once.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var errs []error
		for _, srv := range l.servers {
			if e := srv.ShutdownContext(ctx); e != nil {
				errs = append(errs, e)
			}
		}
		for range 2 {
			if e := <-l.errs; e != nil {
				errs = append(errs, e)
			}
		}
		err = errors.Join(errs...)
	})
	return err
}
